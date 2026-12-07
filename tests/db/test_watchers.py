# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The sample watcher end to end against the migrated database (oaf-triggers#3; contract M11).

The loop runs as the trigger service's firing login (``oaf_triggers_worker``, oaf-triggers#24): A16
enqueues poll jobs through M1's A169, M1's ``oaf.dequeue_firing_job('watcher_poll')`` hands each a
``job`` credential bound to it, and under that credential the loop fetches, records item firings,
starts runs and marks items seen.

Two stand-ins, each checking what its real module checks:

* ``Egress`` is M10's ``proxy_fetch`` as contract M10 section 2 states it: the forwarded
  credential must be a live ``job`` bound to a ``watcher_poll`` of a trigger of its own tenant
  (M10 admits route kind ``watcher`` only for service ``triggers`` under ``job``); the host is
  resolved **at fetch time**, from a table the test changes (a DNS change between save and poll);
  a non-global address is refused unless the operator's allowlist names it for that tenant and
  route kind; redirects are followed up to five hops, each hop resolved and checked the same way;
  every refusal is one ``egress.unreachable``. The rules are M10's and are tested there
  (oaf-runner's ``test_proxy_fetch``); what these tests measure is the watcher: that every fetch is
  this call, under its own poll credential and route kind, that it never resolves or connects to
  a source itself, never follows a redirect answer itself, and that a refusal starts nothing.
* ``M9`` is ``start_triggered_run``: the credential must be a live ``job`` bound to a
  ``watcher_poll`` of that trigger in that tenant (oaf-api#421's binding); same (trigger, firing
  key), same run.
"""

import base64
import ipaddress
import json
import logging
import secrets
import socket
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m09_orchestrator import TriggeredRunRef, TriggerLimits
from oaf_kernel.contracts.m10_runner import OutboundRequest, OutboundResponse
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from pydantic import SecretStr

from oaf_triggers.admin.addresses import check_watcher_url
from oaf_triggers.clients import SecretUseUnavailable
from oaf_triggers.watchers.loop import WatcherLoop
from tests.db.admin_support import (
    AGENT_PIN,
    Wiring,
    pinned_node,
    pinned_target,
    plant_node,
    repin,
)
from tests.dbfixtures import SCHEMA, Rows, scoped, sha256

FEED_HOST = "feed.example.com"
FEED_URL = f"https://{FEED_HOST}/items.json"
PUBLIC = "93.184.216.34"


def _bound(su: psycopg.Connection, ctx: TenantContext) -> tuple[str, dict[str, Any]] | None:
    """(tenant, scope) of the live ``watcher_poll`` job credential ``ctx`` carries, or None."""
    found = su.execute(
        "SELECT tenant_id, bound_scope FROM oaf.credentials WHERE hash = %s AND kind = 'job' "
        "AND bound_source_kind = 'watcher_poll' AND NOT revoked AND expires_at > now()",
        (ctx.credential_hash.get_secret_value(),),
    ).fetchone()
    if found is None or from_uuid(found[0], "ten") != ctx.tenant_id:
        return None
    return str(found[0]), dict(found[1])


@dataclass
class Fetch:
    url: str
    tenant: str
    route_kind: str
    trigger: str | None
    injected: dict[str, str]


@dataclass
class Egress:
    """M10's ``proxy_fetch`` (module docstring)."""

    su: psycopg.Connection
    dns: dict[str, str] = field(default_factory=dict)
    pages: dict[str, tuple[int, dict[str, str], bytes]] = field(default_factory=dict)
    allow: list[tuple[str, str, str]] = field(default_factory=list)  # (tenant, address, kind)
    follow: bool = True  # False: answer a redirect as it is (the loop must not follow it)
    calls: list[Fetch] = field(default_factory=list)
    refusals: list[str] = field(default_factory=list)

    def serve(self, url: str, body: bytes | list[Any], status: int = 200, **headers: str) -> None:
        raw = json.dumps(body).encode() if isinstance(body, list) else body
        self.pages[url] = (status, headers, raw)

    def _refuse(self, why: str) -> ApiError:
        self.refusals.append(why)
        return ApiError("egress.unreachable", status=502)

    def _check(self, url: str, tenant: str, route_kind: str) -> None:
        host = urlsplit(url).hostname or ""
        address = self.dns.get(host)  # resolved now, at fetch time, once per hop
        if address is None:
            raise self._refuse("no such host")
        ip = ipaddress.ip_address(address)
        if not ip.is_global and (tenant, address, route_kind) not in self.allow:
            raise self._refuse(f"{host} is internal")

    async def proxy_fetch(self, ctx: TenantContext, request: OutboundRequest) -> OutboundResponse:
        binding = _bound(self.su, ctx)
        self.calls.append(
            Fetch(
                request.url,
                ctx.tenant_id,
                request.route_kind,
                None if binding is None else binding[1].get("trigger_id"),
                {k: v.get_secret_value() for k, v in request.injected_headers.items()},
            )
        )
        if binding is None or request.route_kind != "watcher":
            raise ApiError("auth.forbidden", status=403)
        url = request.url
        for _hop in range(6):
            self._check(url, ctx.tenant_id, request.route_kind)
            status, headers, body = self.pages.get(url, (404, {}, b""))
            if 300 <= status < 400 and "location" in headers:
                if not self.follow:
                    return OutboundResponse(
                        status=status, headers={"location": headers["location"]}
                    )
                url = urljoin(url, headers["location"])
                continue
            # ``Base64Bytes`` decodes what it is given (oaf-kernel#63).
            return OutboundResponse(status=status, body=base64.b64encode(body))
        raise self._refuse("too many redirects")


class Killed(BaseException):
    """The process dies here: nothing after it runs."""


@dataclass
class M9:
    su: psycopg.Connection
    runs: dict[tuple[str, str], str] = field(default_factory=dict)
    starts: list[tuple[str, str, bool]] = field(default_factory=list)  # (trigger, key, created)
    inputs: list[dict[str, Any]] = field(default_factory=list)
    refuse_with: str | None = None
    kill_after_start: bool = False
    refused: int = 0
    targets: list[TriggerTarget] = field(default_factory=list)
    nodes: list[str | None] = field(default_factory=list)  # each start's source node

    async def start_triggered_run(
        self,
        ctx: TenantContext,
        trigger_id: str,
        firing_key: str,
        input: dict[str, Any],
        limits: TriggerLimits,
        run_id: str,
        target: TriggerTarget,
        source_node_id: str | None,
    ) -> TriggeredRunRef:
        binding = _bound(self.su, ctx)
        if (
            binding is None
            or from_uuid(uuid.UUID(binding[1]["trigger_id"]), "trg") != trigger_id
            # Only what the bound trigger's row pins (oaf-kernel#216).
            or target != pinned_target(self.su, trigger_id)
            # ... at the row's node (oaf-orchestrator#104).
            or source_node_id != pinned_node(self.su, trigger_id)
        ):
            self.refused += 1
            raise ApiError("auth.forbidden", status=403)
        self.targets.append(target)
        self.nodes.append(source_node_id)
        if self.refuse_with is not None:
            raise ApiError(self.refuse_with, status=429)
        existing = self.runs.get((trigger_id, firing_key))
        created = existing is None
        if created:
            self.runs[(trigger_id, firing_key)] = run_id
            self.inputs.append(input)
        self.starts.append((trigger_id, firing_key, created))
        if self.kill_after_start:
            raise Killed
        return TriggeredRunRef(run_id=existing or run_id, created=created)

    def runs_for(self, trigger: uuid.UUID) -> int:
        trg = from_uuid(trigger, "trg")
        return sum(1 for (t, _k) in self.runs if t == trg)


class Secrets:
    """M3's ``use_secret`` by handle: a fresh plaintext per call, remembered for the scan."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.handed: list[str] = []

    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue:
        self.calls.append((secret_id, reason))
        value = "wsec-" + secrets.token_hex(24)
        self.handed.append(value)
        return SecretValue(kind="api_key", fields={"api_key": SecretStr(value)})


@dataclass
class World:
    wiring: Wiring
    egress: Egress
    m9: M9
    secrets: Secrets
    resolved: list[str]

    @property
    def su(self) -> psycopg.Connection:
        return self.wiring.su

    @property
    def rows(self) -> Rows:
        return self.wiring.rows

    def loop(self, **kwargs: Any) -> WatcherLoop:
        return WatcherLoop(
            worker_engine=self.wiring.firing,
            orchestrator=kwargs.get("orchestrator", self.m9),
            egress=self.egress,
            secrets=kwargs.get("secrets", self.secrets),
        )

    def watcher(
        self,
        tenant: uuid.UUID | None = None,
        *,
        url: str = FEED_URL,
        source: str = "http_poll",
        max_starts_per_minute: int = 60,
        max_running: int = 10,
    ) -> tuple[uuid.UUID, uuid.UUID]:
        """A live watcher trigger, due now, whose URL passed the save-time check."""
        tenant = tenant or self.rows.tenant()
        check_watcher_url(url)
        trigger = uuid.uuid4()
        self.su.execute(
            f"INSERT INTO {SCHEMA}.triggers (tenant_id, id, kind, target_kind, target_id, "
            "target_version, max_running, max_starts_per_minute, created_by_kind, "
            "created_by_id) VALUES (%s, %s, 'watcher', 'diagnostic', 'diagnostic', 1, %s, %s, "
            "'user', 'usr_planted')",
            (tenant, trigger, max_running, max_starts_per_minute),
        )
        self.su.execute(
            f"INSERT INTO {SCHEMA}.watchers (tenant_id, trigger_id, source, url, interval_s, "
            "next_poll_at) VALUES (%s, %s, %s, %s, 60, now())",
            (tenant, trigger, source, url),
        )
        return tenant, trigger

    def due(self, trigger: uuid.UUID) -> None:
        """The watcher's interval has passed (a fake clock for one row)."""
        self.su.execute(
            f"UPDATE {SCHEMA}.watchers SET next_poll_at = now() WHERE trigger_id = %s", (trigger,)
        )

    def row(self, trigger: uuid.UUID) -> dict[str, Any]:
        cur = self.su.execute(
            f"SELECT status, failures, last_error FROM {SCHEMA}.watchers WHERE trigger_id = %s",
            (trigger,),
        )
        names = [d.name for d in cur.description or ()]
        found = cur.fetchone()
        assert found is not None
        return dict(zip(names, found, strict=True))

    def seen(self, trigger: uuid.UUID) -> set[str]:
        found = self.su.execute(
            f"SELECT item_key FROM {SCHEMA}.watcher_seen WHERE trigger_id = %s", (trigger,)
        ).fetchall()
        return {r[0] for r in found}

    def firings(self, trigger: uuid.UUID) -> dict[str, tuple[str, str | None]]:
        found = self.su.execute(
            f"SELECT firing_key, outcome, limit_hit FROM {SCHEMA}.trigger_firings "
            "WHERE trigger_id = %s AND source = 'watcher'",
            (trigger,),
        ).fetchall()
        return {k: (o, h) for k, o, h in found}

    def events(self, trigger: uuid.UUID, type_: str) -> list[dict[str, Any]]:
        found = self.su.execute(
            f"SELECT payload FROM {SCHEMA}.outbox WHERE trigger_id = %s AND type = %s ORDER BY seq",
            (trigger, type_),
        ).fetchall()
        return [r[0] for r in found]

    def live_poll_credentials(self, tenant: uuid.UUID) -> int:
        found = self.su.execute(
            "SELECT count(*) FROM oaf.credentials WHERE tenant_id = %s AND kind = 'job' "
            "AND bound_source_kind = 'watcher_poll' AND NOT revoked AND expires_at > now()",
            (tenant,),
        ).fetchone()
        assert found is not None
        return int(found[0])


def items(*ids: str) -> list[dict[str, str]]:
    return [{"id": i, "title": f"item {i}"} for i in ids]


def key(item_id: str) -> str:
    return sha256(json.dumps(item_id))


@pytest.fixture
async def world(wiring: Wiring, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[World]:
    resolved: list[str] = []
    real_getaddrinfo: Callable[..., Any] = socket.getaddrinfo
    real_connect = socket.create_connection

    def getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(host, str) and host.endswith(".example.com"):
            resolved.append(host)
            raise AssertionError("the watcher resolved its source itself")
        return real_getaddrinfo(host, *args, **kwargs)

    def create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
        if str(address[0]).endswith(".example.com"):
            resolved.append(str(address[0]))
            raise AssertionError("the watcher connected to its source itself")
        return real_connect(address, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", create_connection)
    su = wiring.su
    egress = Egress(su, dns={FEED_HOST: PUBLIC})
    found = World(wiring, egress, M9(su), Secrets(), resolved)
    try:
        yield found
    finally:
        if wiring.rows.tenants:
            su.execute("DELETE FROM oaf.jobs WHERE tenant_id = ANY(%s)", (wiring.rows.tenants,))


# ----------------------------------------------------------------------------- firing once


async def test_watcher_three_new_items_start_three_runs(world: World) -> None:
    tenant, trigger = world.watcher()
    world.egress.serve(FEED_URL, items("a", "b", "c"))
    tick = await world.loop().tick()
    assert (tick.enqueued, tick.polled, tick.started) == (1, 1, 3)
    assert world.m9.runs_for(trigger) == 3
    keys = {key("a"), key("b"), key("c")}
    assert world.seen(trigger) == keys
    assert world.firings(trigger) == dict.fromkeys(keys, ("started", None))
    assert len(world.events(trigger, "trigger.trigger.fired")) == 3
    # Each run's input is its item, and the payload is cleared once started.
    assert sorted(i["item"]["id"] for i in world.m9.inputs) == ["a", "b", "c"]
    payloads = world.su.execute(
        f"SELECT count(*) FROM {SCHEMA}.trigger_firings WHERE trigger_id = %s "
        "AND payload IS NOT NULL",
        (trigger,),
    ).fetchone()
    assert payloads == (0,)
    # The poll job finished and its one credential is spent.
    assert world.live_poll_credentials(tenant) == 0
    assert world.row(trigger) == {"status": "active", "failures": 0, "last_error": None}


async def test_watcher_items_start_the_target_the_trigger_pins(world: World) -> None:
    """oaf-kernel#216: each item's start names the trigger row's pin."""
    _, trigger = world.watcher()
    repin(world.su, trigger, AGENT_PIN)
    world.egress.serve(FEED_URL, items("a", "b"))
    assert (await world.loop().tick()).started == 2
    assert world.m9.targets == [AGENT_PIN, AGENT_PIN]
    assert world.m9.refused == 0


async def test_watcher_items_start_at_the_trigger_rows_node(world: World) -> None:
    """oaf-orchestrator#104: each item's start names the row's ``source_node_id``."""
    _, trigger = world.watcher()
    plant_node(world.su, trigger, "feed")
    world.egress.serve(FEED_URL, items("a", "b"))
    assert (await world.loop().tick()).started == 2
    assert world.m9.nodes == ["feed", "feed"]
    assert world.m9.refused == 0


async def test_watcher_restart_never_replays_seen_items(world: World) -> None:
    _, trigger = world.watcher()
    world.egress.serve(FEED_URL, items("a", "b", "c"))
    await world.loop().tick()
    world.due(trigger)
    restarted = world.loop()  # a new process: nothing but the database carries over
    assert (await restarted.tick()).started == 0
    assert world.m9.runs_for(trigger) == 3
    assert len(world.m9.starts) == 3, "no seen item was even offered to M9 again"
    world.egress.serve(FEED_URL, items("a", "b", "c", "d"))
    world.due(trigger)
    assert (await restarted.tick()).started == 1
    assert world.m9.runs_for(trigger) == 4


async def test_watcher_killed_between_start_and_seen_starts_item_once(world: World) -> None:
    _, trigger = world.watcher()
    world.egress.serve(FEED_URL, items("a"))
    world.m9.kill_after_start = True
    with pytest.raises(Killed):
        await world.loop().tick()
    assert world.seen(trigger) == set(), "killed before the seen mark"
    assert world.firings(trigger) == {key("a"): ("pending", None)}
    world.m9.kill_after_start = False
    world.due(trigger)
    await world.loop().tick()  # restarted
    assert world.m9.runs_for(trigger) == 1
    # The retry carried the same firing key and was answered the run already made.
    assert [created for *_, created in world.m9.starts] == [True, False]
    assert world.seen(trigger) == {key("a")}
    assert world.firings(trigger) == {key("a"): ("started", None)}


async def test_watcher_over_limit_leaves_item_for_next_poll(world: World) -> None:
    _, trigger = world.watcher(max_starts_per_minute=2)
    world.egress.serve(FEED_URL, items("a", "b", "c"))
    assert (await world.loop().tick()).started == 2
    assert world.seen(trigger) == {key("a"), key("b")}
    assert world.firings(trigger)[key("c")] == ("limited", "max_starts_per_minute")
    assert [e["limit"] for e in world.events(trigger, "trigger.trigger.limited")] == [
        "max_starts_per_minute"
    ]
    # The minute passes: the item is still unseen, so the next poll starts it.
    world.su.execute(
        f"UPDATE {SCHEMA}.trigger_firings SET admissions = '{{}}', "
        "fired_at = now() - interval '2 minutes' WHERE trigger_id = %s",
        (trigger,),
    )
    world.due(trigger)
    assert (await world.loop().tick()).started == 1
    assert world.seen(trigger) == {key("a"), key("b"), key("c")}
    assert world.m9.runs_for(trigger) == 3


async def test_watcher_over_max_running_leaves_item_unseen(world: World) -> None:
    _, trigger = world.watcher()
    world.egress.serve(FEED_URL, items("a", "b"))
    world.m9.refuse_with = "run.trigger_limit_reached"
    assert (await world.loop().tick()).started == 0
    assert world.seen(trigger) == set()
    assert world.firings(trigger) == {key("a"): ("limited", "max_running")}
    world.m9.refuse_with = None
    world.due(trigger)
    assert (await world.loop().tick()).started == 2
    assert world.seen(trigger) == {key("a"), key("b")}


async def test_failing_watcher_stops_and_raises_alert(world: World) -> None:
    tenant, trigger = world.watcher()
    world.egress.serve(FEED_URL, b"upstream body that must never be stored", status=500)
    statuses = []
    for _ in range(10):
        await world.loop().tick()
        statuses.append(world.row(trigger)["status"])
        world.due(trigger)
    assert statuses == ["active"] * 2 + ["failing"] * 7 + ["stopped"]
    assert world.row(trigger) == {
        "status": "stopped",
        "failures": 10,
        "last_error": "watcher.source_unreachable",
    }
    trg = from_uuid(trigger, "trg")
    assert world.events(trigger, "trigger.watcher.failing") == [
        {"trigger_id": trg, "error": "watcher.source_unreachable"}
    ]
    # What M13 raises "a watcher stops" from, read through M11's own reader (0004).
    assert world.events(trigger, "trigger.watcher.stopped") == [
        {"trigger_id": trg, "reason": "source_unreachable"}
    ]
    # A stopped watcher is polled no more.
    tick = await world.loop().tick()
    assert (tick.enqueued, len(world.egress.calls)) == (0, 10)
    assert world.live_poll_credentials(tenant) == 0


async def test_a_good_poll_resets_the_failure_count(world: World) -> None:
    _, trigger = world.watcher()
    world.egress.serve(FEED_URL, b"not json")
    for _ in range(3):
        await world.loop().tick()
        world.due(trigger)
    assert world.row(trigger)["status"] == "failing"
    world.egress.serve(FEED_URL, items("a"))
    await world.loop().tick()
    assert world.row(trigger) == {"status": "active", "failures": 0, "last_error": None}


# ------------------------------------------------------------------------- the only way out


async def test_watcher_poll_goes_only_through_proxy_fetch(world: World) -> None:
    tenant, trigger = world.watcher()
    world.egress.serve(FEED_URL, items("a"))
    await world.loop().tick()
    assert [(c.url, c.tenant, c.route_kind, c.trigger) for c in world.egress.calls] == [
        (FEED_URL, from_uuid(tenant, "ten"), "watcher", str(trigger))
    ]
    assert world.egress.calls[0].injected == {}, "the sample watcher sends no credential"
    assert world.resolved == [], "the source was resolved or connected to outside M10"


async def test_rebinding_to_an_internal_address_is_refused_at_fetch_time(world: World) -> None:
    tenant, trigger = world.watcher()  # saved while the name resolved to a public address
    world.egress.serve(FEED_URL, items("a"))
    assert (await world.loop().tick()).started == 1
    # The name now answers an internal address (DNS rebinding): the next poll is refused.
    world.egress.dns[FEED_HOST] = "10.0.0.7"
    world.egress.serve(FEED_URL, items("a", "b"))
    world.due(trigger)
    assert (await world.loop().tick()).started == 0
    assert world.egress.refusals == [f"{FEED_HOST} is internal"]
    assert world.m9.runs_for(trigger) == 1
    assert world.seen(trigger) == {key("a")}
    assert world.row(trigger)["failures"] == 1
    assert world.resolved == []
    assert world.live_poll_credentials(tenant) == 0


@pytest.mark.parametrize(
    "target", ["http://169.254.169.254/latest/meta-data", "http://db.internal.example.com/"]
)
async def test_a_redirect_to_an_internal_host_is_refused(world: World, target: str) -> None:
    _, trigger = world.watcher()
    world.egress.dns["db.internal.example.com"] = "10.1.2.3"
    world.egress.dns["169.254.169.254"] = "169.254.169.254"
    world.egress.serve(FEED_URL, b"", status=302, location=target)
    world.egress.serve(target, items("a"))
    assert (await world.loop().tick()).started == 0
    assert len(world.egress.refusals) == 1 and "internal" in world.egress.refusals[0]
    assert world.m9.runs_for(trigger) == 0
    assert world.row(trigger)["failures"] == 1
    # The control: a redirect to a public host is followed (by M10) and its items start.
    world.egress.dns["cdn.example.com"] = "151.101.1.1"
    world.egress.serve(FEED_URL, b"", status=302, location="https://cdn.example.com/x")
    world.egress.serve("https://cdn.example.com/x", items("a"))
    world.due(trigger)
    assert (await world.loop().tick()).started == 1


async def test_a_redirect_answer_is_never_followed_by_the_watcher(world: World) -> None:
    _, trigger = world.watcher()
    world.egress.follow = False  # the answer comes back as a 3xx with its location
    world.egress.dns["cdn.example.com"] = "151.101.1.1"
    world.egress.serve(FEED_URL, b"", status=301, location="https://cdn.example.com/x")
    world.egress.serve("https://cdn.example.com/x", items("a"))
    assert (await world.loop().tick()).started == 0
    assert [c.url for c in world.egress.calls] == [FEED_URL]
    assert world.row(trigger)["failures"] == 1
    assert world.resolved == []


async def test_the_egress_allowlist_applies_to_the_watchers_own_tenant_and_route(
    world: World,
) -> None:
    url = "https://intranet.example.com/items.json"
    world.egress.dns["intranet.example.com"] = "10.20.0.5"
    world.egress.serve(url, items("a"))
    mine, my_trigger = world.watcher(url=url)
    _, their_trigger = world.watcher(url=url)
    world.egress.allow.append((from_uuid(mine, "ten"), "10.20.0.5", "watcher"))
    await world.loop().tick()
    assert world.m9.runs_for(my_trigger) == 1
    assert world.m9.runs_for(their_trigger) == 0, "the entry names only the first tenant"
    assert world.row(their_trigger)["failures"] == 1
    # An entry for another route kind admits no watcher poll.
    world.egress.allow[:] = [(from_uuid(mine, "ten"), "10.20.0.5", "key_test")]
    world.egress.serve(url, items("a", "b"))
    world.due(my_trigger)
    assert (await world.loop().tick()).started == 0


async def test_an_internal_stored_url_is_refused_before_any_fetch(world: World) -> None:
    _, trigger = world.watcher()
    # A row that bypassed the save-time check (written by hand): checked again at poll time.
    world.su.execute(
        f"UPDATE {SCHEMA}.watchers SET url = 'http://127.0.0.1:9000/internal' "
        "WHERE trigger_id = %s",
        (trigger,),
    )
    await world.loop().tick()
    assert world.egress.calls == []
    assert world.row(trigger)["failures"] == 1


# ------------------------------------------------------------------------------- tenants


def _poll_credential(
    firing: psycopg.Connection, tenant: uuid.UUID, trigger: uuid.UUID | None = None
) -> tuple[str, uuid.UUID]:
    """Enqueue and take a poll job of this tenant (of this trigger, when named) as the firing
    login: (credential hash, job)."""
    firing.execute("SELECT * FROM oaf.enqueue_watcher_polls()")
    for _ in range(10):
        row = firing.execute(
            "SELECT job_id, job_tenant_id, trigger_id, credential "
            "FROM oaf.dequeue_firing_job('watcher_poll')"
        ).fetchone()
        assert row is not None, "no poll job for the tenant"
        if row[1] == tenant and trigger in (None, row[2]):
            return sha256(row[3]), row[0]
    raise AssertionError("the tenant's poll job was not handed out")


RECORD = "SELECT status FROM m11_triggers.record_watcher_firing(%s, %s, '{}'::jsonb)"


def _refused(
    firing: psycopg.Connection, hashed: str, tenant: uuid.UUID, trigger: uuid.UUID
) -> None:
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with scoped(firing, hashed, tenant):
            firing.execute(RECORD, (trigger, key("a")))


async def test_another_tenants_watcher_is_unreachable(
    world: World, firing: psycopg.Connection
) -> None:
    mine, my_trigger = world.watcher()
    theirs, their_trigger = world.watcher()
    world.su.execute(
        f"INSERT INTO {SCHEMA}.watcher_seen (tenant_id, trigger_id, item_key) VALUES (%s, %s, %s)",
        (theirs, their_trigger, key("x")),
    )
    hashed, _job = _poll_credential(firing, mine)
    with scoped(firing, hashed, mine) as kind:
        assert kind == "job"
        # The control: its own trigger is recorded.
        assert firing.execute(RECORD, (my_trigger, key("a"))).fetchone() == ("start",)
        for table in ("watchers", "watcher_seen", "trigger_firings", "triggers"):
            found = firing.execute(
                f"SELECT count(*) FROM {SCHEMA}.{table} WHERE "
                + ("id" if table == "triggers" else "trigger_id")
                + " = %s",
                (their_trigger,),
            ).fetchone()
            assert found == (0,), table
        updated = firing.execute(
            f"UPDATE {SCHEMA}.watchers SET failures = failures + 1 WHERE trigger_id = %s",
            (their_trigger,),
        )
        assert updated.rowcount == 0
    # Theirs is refused, as is a trigger that does not exist: the credential is bound to mine.
    _refused(firing, hashed, mine, their_trigger)
    _refused(firing, hashed, mine, uuid.uuid4())
    # Claiming their tenant with my credential is no credential at all.
    _refused(firing, hashed, theirs, their_trigger)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with scoped(firing, hashed, mine):
            firing.execute(
                f"INSERT INTO {SCHEMA}.watcher_seen (tenant_id, trigger_id, item_key) "
                "VALUES (%s, %s, %s)",
                (theirs, their_trigger, key("y")),
            )
    assert world.firings(their_trigger) == {}
    assert world.seen(their_trigger) == {key("x")}
    assert world.row(their_trigger)["failures"] == 0


async def test_a_poll_credential_cannot_fire_another_watcher_of_its_own_tenant(
    world: World, firing: psycopg.Connection
) -> None:
    """Watcher A's poll credential records A's items and never B's, in the same tenant."""
    tenant, watcher_a = world.watcher()
    _, watcher_b = world.watcher(tenant)
    hashed, _job = _poll_credential(firing, tenant, watcher_a)
    with scoped(firing, hashed, tenant):
        assert firing.execute(RECORD, (watcher_a, key("a"))).fetchone() == ("start",)
    _refused(firing, hashed, tenant, watcher_b)
    assert world.firings(watcher_b) == {}


async def test_only_a_live_watcher_poll_binding_records_a_firing(
    world: World, firing: psycopg.Connection
) -> None:
    """A plain job, a job bound to this trigger as another kind of firing, and a poll credential
    once its job is finished (revoked), record nothing."""
    tenant, trigger = world.watcher()
    plain = world.rows.credential("job", tenant=tenant)
    _refused(firing, plain.hash, tenant, trigger)
    # A credential bound to this trigger, but as another kind of firing (a schedule slot's).
    other_kind = world.rows.credential("job", tenant=tenant)
    world.su.execute(
        "UPDATE oaf.credentials SET bound_source_kind = 'schedule_firing', "
        "bound_source_id = gen_random_uuid(), bound_scope = jsonb_build_object("
        "'trigger_id', %s::text, 'firing_key', 'schedule:x') WHERE hash = %s",
        (str(trigger), other_kind.hash),
    )
    _refused(firing, other_kind.hash, tenant, trigger)
    hashed, job = _poll_credential(firing, tenant, trigger)
    with scoped(firing, hashed, tenant):
        firing.execute("SELECT oaf.finish_firing_job(%s, true)", (job,))
    _refused(firing, hashed, tenant, trigger)
    assert world.firings(trigger) == {}


async def test_an_item_too_large_is_skipped_seen_and_never_blocks_the_next(world: World) -> None:
    _, trigger = world.watcher()
    world.egress.serve(FEED_URL, [{"id": "big", "blob": "x" * 70_000}, {"id": "a"}, {"id": "b"}])
    assert (await world.loop().tick()).started == 2
    assert world.seen(trigger) == {key("big"), key("a"), key("b")}
    assert world.firings(trigger)[key("big")] == ("refused", None)
    reason = world.su.execute(
        f"SELECT response FROM {SCHEMA}.trigger_firings WHERE firing_key = %s", (key("big"),)
    ).fetchone()
    assert reason == ({"skipped": "item_too_large"},)
    assert [i["item"]["id"] for i in world.m9.inputs] == ["a", "b"]
    # It holds no admission: the next poll is not limited by it.
    world.due(trigger)
    assert (await world.loop().tick()).started == 0
    assert len(world.m9.starts) == 2


async def test_a_session_credential_records_no_watcher_firing(
    world: World, firing: psycopg.Connection
) -> None:
    tenant, trigger = world.watcher()
    session = world.rows.credential("session", tenant=tenant)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with scoped(firing, session.hash, tenant):
            firing.execute(
                "SELECT * FROM m11_triggers.record_watcher_firing(%s, %s, '{}'::jsonb)",
                (trigger, key("a")),
            )
    assert world.firings(trigger) == {}


async def test_the_loop_never_polls_another_tenants_watcher_under_a_poll_credential(
    world: World,
) -> None:
    """Two tenants' watchers in one pass: each fetch carries its own tenant's credential and
    each run its own trigger; M9 refused nothing."""
    mine, my_trigger = world.watcher()
    theirs, their_trigger = world.watcher()
    world.egress.serve(FEED_URL, items("a"))
    await world.loop().tick()
    pairs = {(c.tenant, c.trigger) for c in world.egress.calls}
    assert pairs == {
        (from_uuid(mine, "ten"), str(my_trigger)),
        (from_uuid(theirs, "ten"), str(their_trigger)),
    }
    assert world.m9.refused == 0
    assert world.m9.runs_for(my_trigger) == world.m9.runs_for(their_trigger) == 1


# ----------------------------------------------------------------------------- the secret


def _secret_job(su: psycopg.Connection, tenant: uuid.UUID, trigger: uuid.UUID) -> uuid.UUID:
    """A poll job naming a secret, as a phase 4 connector watcher's A16 would write it (A16 here
    never passes one), planted through M1's A169 itself."""
    secret = uuid.uuid4()
    su.execute(
        "SELECT oaf.enqueue_firing_job_row(%s, 'watcher_poll', %s, NULL, %s)",
        (tenant, trigger, secret),
    )
    su.execute(
        f"UPDATE {SCHEMA}.watchers SET next_poll_at = now() + interval '1 hour' "
        "WHERE trigger_id = %s",
        (trigger,),
    )
    return secret


async def test_the_secret_is_used_by_handle_for_one_fetch_and_never_kept(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    tenant, trigger = world.watcher()
    world.egress.serve(FEED_URL, items("a"))
    secret = _secret_job(world.su, tenant, trigger)
    caplog.set_level(logging.DEBUG)
    await world.loop().tick()
    assert world.secrets.calls == [(from_uuid(secret, "sec"), "watcher_poll")]
    [value] = world.secrets.handed
    [call] = world.egress.calls
    assert call.injected == {"authorization": f"Bearer {value}"}
    assert world.m9.runs_for(trigger) == 1
    # Nowhere else: not in a log line, the watcher row, a firing, an event or a run's input.
    assert value not in caplog.text
    stored = world.su.execute(
        f"SELECT (SELECT coalesce(string_agg(w::text, ''), '') FROM {SCHEMA}.watchers w "
        "WHERE w.trigger_id = %s) || (SELECT coalesce(string_agg(f::text, ''), '') FROM "
        f"{SCHEMA}.trigger_firings f WHERE f.trigger_id = %s) || (SELECT "
        f"coalesce(string_agg(o::text, ''), '') FROM {SCHEMA}.outbox o WHERE o.trigger_id = %s)",
        (trigger, trigger, trigger),
    ).fetchone()
    assert stored is not None and value not in stored[0]
    assert value not in json.dumps(world.m9.inputs)


class _RefusingSecretUse:
    """M3 refusing a handle, which is what a revoked or deleted secret looks like from a poll.

    This stood in for ``clients.UndeclaredSecretUse`` while the kernel declared no ``use_secret``
    for this service. It declares one now (oaf-kernel#226) and ``clients.SecretUseClient`` calls
    it, so what this asserts is no longer "the operation does not exist" but **"M3 said no"** --
    the same poll outcome, for the reason that will actually happen in an installation.
    """

    async def use_secret(self, ctx: object, secret_id: str, reason: str) -> object:
        raise SecretUseUnavailable("m03.use_secret refused this handle")


async def test_a_secret_this_process_cannot_use_fails_the_poll_without_a_fetch(
    world: World,
) -> None:
    tenant, trigger = world.watcher()
    world.egress.serve(FEED_URL, items("a"))
    _secret_job(world.su, tenant, trigger)
    await world.loop(secrets=_RefusingSecretUse()).tick()
    assert world.egress.calls == []
    assert world.row(trigger)["last_error"] == "watcher.connection_needs_attention"
    assert world.live_poll_credentials(tenant) == 0


async def test_a_turned_off_watcher_is_not_polled(world: World) -> None:
    tenant, trigger = world.watcher()
    world.su.execute(f"UPDATE {SCHEMA}.triggers SET enabled = false WHERE id = %s", (trigger,))
    tick = await world.loop().tick()
    assert tick.enqueued == 0 and world.egress.calls == []
    assert world.live_poll_credentials(tenant) == 0


async def test_a_seen_item_is_never_recorded_again(
    world: World, firing: psycopg.Connection
) -> None:
    """The definer's own check, behind the loop's: a seen key gets no firing and no run id."""
    tenant, trigger = world.watcher()
    world.su.execute(
        f"INSERT INTO {SCHEMA}.watcher_seen (tenant_id, trigger_id, item_key) VALUES (%s, %s, %s)",
        (tenant, trigger, key("a")),
    )
    hashed, _job = _poll_credential(firing, tenant, trigger)
    with scoped(firing, hashed, tenant):
        found = firing.execute(
            "SELECT status, run_id FROM m11_triggers.record_watcher_firing(%s, %s, '{}'::jsonb)",
            (trigger, key("a")),
        ).fetchone()
    assert found == ("seen", None)
    assert world.firings(trigger) == {}
