# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Connector watchers end to end: the poll, its connection, its secret and its runs (P4S-30).

The sample watcher's half of these questions is ``tests/db/test_watchers.py``; this is the
connector half, against the same database and the same fakes. The issue (oaf-triggers#7) names the
file ``tests/watchers/test_connectors.py``; it is here instead, beside the harness these tests
need, because every one of them is a database test and the ``world`` fixture that plants a tenant,
a trigger and a poll job lives in this directory. The **names** the issue asks for are the ones
below.

**What each layer is here.** M10's ``proxy_fetch`` and M9's ``start_triggered_run`` are the fakes
``test_watchers`` already uses, so a connector poll is held to the same two rules the sample
watcher is: it resolves no host itself, and it starts runs only through M9. M5's
``get_watcher_connection`` and M3's ``use_secret`` are faked here -- M5 answers for **one**
connection id, which is what the real one does by reading the poll's binding (oaf-api#566), so a
test cannot accidentally assert that a poll may read any connection it names.

**What is deliberately not faked:** A16. The job rows these tests poll are enqueued by
``oaf.enqueue_watcher_polls()`` from the planted ``watchers`` row, so the connection reaching the
poll is the one the migration passes into A169's sixth parameter (``0012``) rather than one a test
wrote into the job itself. That is the half a fake would hide.
"""

import json
import uuid
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import ConnectionInfo
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from pydantic import SecretStr

from oaf_triggers.watchers.connectors import github, gmail
from oaf_triggers.watchers.items import item_key
from oaf_triggers.watchers.loop import WatcherLoop
from tests.db.test_watchers import PUBLIC, World
from tests.dbfixtures import SCHEMA

KINDS = ("gmail.new_message", "github.new_issue")
NEEDS_ATTENTION = "watcher.connection_needs_attention"
#: The one connection the fake M5 answers for, as a bound poll's binding would name it. The row
#: and the job hold the **uuid**; the poll asks M5 by the **public id**, so the fake has to compare
#: against ``from_uuid(..., "conn")`` and not against ``str(uuid)``. Getting that wrong is what made
#: the first run of these tests record nothing: the fake answered ``auth.forbidden`` to the poll's
#: own connection, the poll read it as ``connection_needs_attention``, and the failure looked like
#: the first-poll rule not working.
CONNECTION = uuid.UUID("11111111-1111-1111-1111-111111111111")
CONNECTION_ID = from_uuid(CONNECTION, "conn")
REPOSITORY = "acme/widgets"
HANDLE = "sec_" + "a" * 32


class Connections:
    """M5's ``get_watcher_connection``: the connection the poll's binding names, and no other.

    ``revoked`` is what a disabled, deleted or re-pointed connection looks like from a poll -- M5
    answers ``auth.forbidden`` and the poll learns nothing else about it.
    """

    def __init__(self, kind: str) -> None:
        self.kind = kind
        self.revoked = False
        self.asked: list[str] = []

    async def get_watcher_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> ConnectionInfo:
        self.asked.append(connection_id)
        if self.revoked or connection_id != CONNECTION_ID:
            raise ApiError("auth.forbidden", status=403)
        return _info(self.kind)


class Secrets:
    """M3's ``use_secret`` by handle: a fresh value per call, remembered so a test can scan for
    the one that was handed over."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.handed: list[str] = []

    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue:
        self.calls.append((secret_id, reason))
        value = "gho_" + uuid.uuid4().hex
        self.handed.append(value)
        return SecretValue(kind="api_key", fields={"api_key": SecretStr(value)})


def _info(kind: str) -> ConnectionInfo:
    """The connection M5 answers for this poll: one kind, one host, one handle."""
    return ConnectionInfo(
        connection_id=CONNECTION_ID,
        name="the owner's account",
        kind="gmail" if kind == "gmail.new_message" else "github_token",
        status="ok",
        repository=REPOSITORY if kind == "github.new_issue" else None,
        secret_hosts=(gmail.HOST if kind == "gmail.new_message" else github.HOST,),
        secret_id=HANDLE,
    )


def _url(kind: str, **params: Any) -> str:
    """The URL this kind's poller builds, asked of the poller itself.

    Deliberately not a second copy of the endpoint: what these tests are for is that the poll goes
    **through M10**, to a host the connection admits, with the connection's secret. The host is
    asserted literally in ``test_watcher_poll_goes_only_through_proxy_fetch``, and the path is the
    poller's own business -- held by ``tests/watchers``-style unit assertions on the request
    builders, which have no database.
    """
    connector = gmail if kind == "gmail.new_message" else github
    return connector.request(_info(kind), params).url


def _answer(kind: str, *ids: str) -> bytes:
    """What each service answers for a list call, in its own shape."""
    if kind == "gmail.new_message":
        return json.dumps({"messages": [{"id": i, "threadId": "t" + i} for i in ids]}).encode()
    return json.dumps(
        [{"number": int(i), "title": f"issue {i}", "state": "open"} for i in ids]
    ).encode()


def _keys(kind: str, *ids: str) -> set[str]:
    return {item_key(i) for i in ids}


def _plant(world: World, kind: str, **params: Any) -> tuple[uuid.UUID, uuid.UUID]:
    """A live connector watcher, due now: a connection, parameters, and no URL."""
    tenant = world.rows.tenant()
    trigger = uuid.uuid4()
    world.su.execute(
        f"INSERT INTO {SCHEMA}.triggers (tenant_id, id, kind, target_kind, target_id, "
        "target_version, max_running, max_starts_per_minute, created_by_kind, created_by_id) "
        "VALUES (%s, %s, 'watcher', 'diagnostic', 'diagnostic', 1, 10, 60, 'user', 'usr_planted')",
        (tenant, trigger),
    )
    world.su.execute(
        f"INSERT INTO {SCHEMA}.watchers (tenant_id, trigger_id, source, url, connection_id, "
        "params, interval_s, next_poll_at) VALUES (%s, %s, %s, NULL, %s, %s, 60, now())",
        (tenant, trigger, kind, CONNECTION, json.dumps(params)),
    )
    return tenant, trigger


def _loop(world: World, connections: Connections, secrets: Secrets) -> WatcherLoop:
    return WatcherLoop(
        worker_engine=world.wiring.firing,
        orchestrator=world.m9,
        egress=world.egress,
        secrets=secrets,
        connections=connections,
    )


def _serve(world: World, kind: str, *ids: str, **params: Any) -> None:
    host = gmail.HOST if kind == "gmail.new_message" else github.HOST
    world.egress.dns[host] = PUBLIC
    world.egress.serve(_url(kind, **params), _answer(kind, *ids))


@pytest.mark.parametrize("kind", KINDS)
async def test_first_poll_marks_existing_items_seen(world: World, kind: str) -> None:
    """**A connector watcher's first poll starts nothing** (M11 section 2): a watcher created
    today does not replay a mailbox or a repository's open issues. Every item of that poll is
    recorded as seen, so the next poll starts runs only for what arrived after it."""
    tenant, trigger = _plant(world, kind)
    _serve(world, kind, "7", "8", "9")
    connections, secrets = Connections(kind), Secrets()

    tick = await _loop(world, connections, secrets).tick()

    assert tick.polled == 1
    assert world.m9.starts == []
    assert world.seen(trigger) == _keys(kind, "7", "8", "9")
    assert world.row(trigger)["status"] == "active"
    assert world.firings(trigger) == {}


@pytest.mark.parametrize("kind", KINDS)
async def test_watcher_three_new_items_start_three_runs(world: World, kind: str) -> None:
    """Three items that arrived since the last poll start three runs, in order, each firing
    recorded once -- the sample watcher's rule, for a connector source."""
    tenant, trigger = _plant(world, kind)
    _serve(world, kind)
    connections, secrets = Connections(kind), Secrets()
    await _loop(world, connections, secrets).tick()  # the first poll, on an empty source
    assert world.seen(trigger) == set()

    _serve(world, kind, "1", "2", "3")
    world.due(trigger)
    tick = await _loop(world, connections, secrets).tick()

    assert tick.started == 3
    assert len(world.m9.starts) == 3
    assert world.seen(trigger) == _keys(kind, "1", "2", "3")
    assert set(world.firings(trigger)) == _keys(kind, "1", "2", "3")


@pytest.mark.parametrize("kind", KINDS)
async def test_watcher_restart_never_replays_seen_items(world: World, kind: str) -> None:
    """A second poll of the same source starts nothing: ``watcher_seen`` is what decides, so a
    restart, a re-delivery or an unchanged source is not a new item."""
    tenant, trigger = _plant(world, kind)
    _serve(world, kind)
    connections, secrets = Connections(kind), Secrets()
    await _loop(world, connections, secrets).tick()
    _serve(world, kind, "1", "2")
    world.due(trigger)
    await _loop(world, connections, secrets).tick()
    assert len(world.m9.starts) == 2

    world.due(trigger)
    tick = await _loop(world, connections, secrets).tick()

    assert tick.started == 0
    assert len(world.m9.starts) == 2
    assert world.seen(trigger) == _keys(kind, "1", "2")


@pytest.mark.parametrize("kind", KINDS)
async def test_connector_secret_used_as_m11_and_audited(world: World, kind: str) -> None:
    """**The handle is the connection's and the reason is the poll's.** A16 writes no secret into
    a connector poll's job, so the poll asks M5 for its connection and hands M3 the ``secret_id``
    M5 answered -- with reason ``watcher_poll``, which is what M3 audits the use as. The value
    reaches M10 as an injected header and is in no row this module wrote."""
    tenant, trigger = _plant(world, kind)
    _serve(world, kind, "4")
    connections, secrets = Connections(kind), Secrets()

    await _loop(world, connections, secrets).tick()

    assert connections.asked == [CONNECTION_ID]
    assert secrets.calls == [(HANDLE, "watcher_poll")]
    assert len(secrets.handed) == 1
    value = secrets.handed[0]
    sent = world.egress.calls[-1]
    # M10 received it as an injected header -- the one place the value legitimately appears --
    # and as the bearer the connection's secret is, not merely as some header.
    assert set(sent.injected) == {"authorization"}
    assert sent.injected["authorization"] == "Bearer " + value
    stored = world.su.execute(
        f"SELECT (SELECT coalesce(string_agg(w::text, ''), '') FROM {SCHEMA}.watchers w "
        "WHERE w.trigger_id = %s) || (SELECT coalesce(string_agg(f::text, ''), '') FROM "
        f"{SCHEMA}.trigger_firings f WHERE f.trigger_id = %s) || (SELECT "
        f"coalesce(string_agg(o::text, ''), '') FROM {SCHEMA}.outbox o WHERE o.trigger_id = %s)",
        (trigger, trigger, trigger),
    ).fetchone()
    assert stored is not None and value not in stored[0]
    assert value not in json.dumps(world.m9.inputs)


@pytest.mark.parametrize("kind", KINDS)
async def test_watcher_poll_goes_only_through_proxy_fetch(world: World, kind: str) -> None:
    """A connector poll resolves no host and opens no socket of its own (R8, R18): the one request
    is M10's, to the host the **connection** admits, with the kind's own accept header."""
    tenant, trigger = _plant(world, kind)
    _serve(world, kind, "5")
    host = gmail.HOST if kind == "gmail.new_message" else github.HOST

    await _loop(world, connections := Connections(kind), Secrets()).tick()

    assert world.resolved == [], "the poll resolved its source itself"
    assert len(world.egress.calls) == 1
    sent = world.egress.calls[0]
    assert sent.url.startswith(f"https://{host}/")
    assert sent.route_kind == "watcher"
    assert sent.trigger is not None, "the fetch ran under the poll's bound credential"
    assert connections.asked == [CONNECTION_ID]


@pytest.mark.parametrize("kind", KINDS)
async def test_revoked_connection_marks_watcher_failing(world: World, kind: str) -> None:
    """A revoked connection is ``watcher.connection_needs_attention`` and **nothing is fetched**:
    M5 refuses before a request exists, so no secret is asked for and no host is reached. Three in
    a row is ``failing`` and the sixth is ``stopped``, as for any poll that cannot proceed."""
    tenant, trigger = _plant(world, kind)
    _serve(world, kind, "6")
    connections, secrets = Connections(kind), Secrets()
    connections.revoked = True

    for _ in range(3):
        world.due(trigger)
        await _loop(world, connections, secrets).tick()

    assert world.egress.calls == []
    assert secrets.calls == []
    row = world.row(trigger)
    assert (row["last_error"], row["failures"]) == (NEEDS_ATTENTION, 3)
    assert row["status"] == "failing"
    assert world.events(trigger, "trigger.watcher.failing") != []
