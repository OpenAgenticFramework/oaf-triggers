# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The watcher loop (contract M11 section 2, the firing sequences: *Watcher*; oaf-triggers#3).

Two steps, repeated every ``poll_s`` (15 s by default; each watcher's own interval, at least 60 s,
decides when it is due):

1. **Enqueue**, with no credential: ``oaf.enqueue_watcher_polls()`` (A16), as the service's own
   firing login ``oaf_triggers_worker`` (oaf-triggers#24), writes one ``watcher_poll`` job per due
   watcher through M1's A169 (migration ``0006``). It answers a count only. **No tenant id ever
   passes through this process.**
2. **Poll**, under each job's own credential: ``oaf.dequeue_firing_job('watcher_poll')`` hands out
   one job at a time with a ``job`` credential **bound to that job**, scope ``{trigger_id}``
   (oaf-api#421). Under it this loop reads the watcher, fetches its URL, and for each new item
   records a firing, starts the run and marks the item seen; then it records the poll on the
   watcher row and finishes the job (``oaf.finish_firing_job``, which revokes the credential).

**The fetch goes only through ``M10.proxy_fetch``** (rulings R8, R18):
``GET``, route kind ``watcher``, under the poll job's credential, so M10 sees this tenant and this
route kind and applies the operator's egress allowlist for exactly those. M10 resolves the host
once, checks the address and connects to that address only, and checks every redirect hop the same
way; any refusal is ``egress.unreachable``. This process never resolves the host and never opens a
socket to it. The stored URL is checked again before each poll (``check_watcher_url``), so a row
that could only name the platform's own network is refused here without a fetch. **A redirect
answer is never followed here**: a ``3xx`` coming back from M10 is a failed poll, not a new
request.

**Exactly once per item.** The item key is the firing key at every layer: one firing row per
(trigger, item) (``record_watcher_firing``), one run per (trigger, key) at M9 (key
``watcher:<item key>``), and the key goes into ``watcher_seen`` only after the start was accepted.
A loop killed between the start and the seen mark leaves the firing ``pending``; the next poll
gets the same run id back, M9 answers the run it already made, and the item is marked seen. Over
``max_starts_per_minute`` or ``max_running`` the item stays unseen for the next poll and the rest
of this poll's items wait with it.

**Failure.** A poll that cannot reach or read its source counts one failure: ``failing`` (and
``trigger.watcher.failing``) at 3 in a row, ``stopped`` (and ``trigger.watcher.stopped``, which
M13 raises the "a watcher stops" alert from) at 10; a good poll sets the count back to 0 and the
watcher ``active``. The error recorded is a code, never the source's answer or a secret.

**A secret, if a poll job names one** (the binding's ``secret_id``; connector watchers, phase 4):
it is asked of M3 by handle for this one fetch, goes only into ``injected_headers`` (which M10 drops
on the first hop to another origin), is dropped when the fetch returns and is never logged. The
sample watcher's jobs name none.

**One object per poll.** A job's tenant, credential and items live in the locals of ``_poll`` and
the ``_Job`` it builds, dropped when it returns (ADR 0014, open bug class). The bearer value is
hashed at once and never logged; logs name exception types and error codes only.
"""

import asyncio
import hashlib
import json
import logging
import signal
import uuid
from dataclasses import dataclass, field
from typing import Any

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m05_tools import ConnectionInfo
from oaf_kernel.contracts.m09_orchestrator import TriggerLimits
from oaf_kernel.contracts.m10_runner import OutboundRequest
from oaf_kernel.contracts.m11_triggers import (
    WATCHER_FAILING_AFTER,
    WATCHER_STOPPED_AFTER,
    TriggerTarget,
)
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from pydantic import SecretStr
from sqlalchemy import bindparam, text
from sqlalchemy.dialects.postgresql import ARRAY, TEXT
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_triggers.admin.addresses import check_watcher_url
from oaf_triggers.ports import EgressFetch, Orchestrator, SecretUse, WatcherConnections
from oaf_triggers.refusals import log_start_refused, owner_of
from oaf_triggers.watchers.connectors import (
    Connector,
    ConnectorRequest,
    UnpollableConnector,
    connector_for,
)
from oaf_triggers.watchers.connectors import (
    SourceUnreadable as ConnectorUnreadable,
)
from oaf_triggers.watchers.http_poll import parse_items
from oaf_triggers.watchers.items import Item, SourceUnreadable, run_input
from oaf_triggers.watchers.rss import parse_feed

__all__ = ["DEFAULT_POLL_S", "MAX_NEW_ITEMS_PER_POLL", "Tick", "WatcherLoop", "serve"]

logger = logging.getLogger("oaf_triggers.watchers")

DEFAULT_POLL_S = 15.0
#: New items one poll starts at most; the rest stay unseen for the next poll.
MAX_NEW_ITEMS_PER_POLL = 100
#: M9's firing key for an item: its source and its key, as the other firings send theirs.
M9_KEY_PREFIX = "watcher:"

UNREACHABLE = "watcher.source_unreachable"
NEEDS_ATTENTION = "watcher.connection_needs_attention"

_ACCEPT = {
    "rss": "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8",
    "http_poll": "application/json",
}

_ENQUEUE = text("SELECT enqueued FROM oaf.enqueue_watcher_polls()")
_TAKE = text(
    "SELECT job_id, job_tenant_id, trigger_id, secret_id, connection_id, credential "
    "FROM oaf.dequeue_firing_job('watcher_poll')"
)
_WATCHER = text(
    "SELECT w.source, w.url, w.status, w.connection_id, w.params, w.last_poll_at, "
    "t.enabled, t.disabled_by_suspension, "
    "t.target_kind, t.target_id, t.target_version, t.source_node_id, "
    "t.created_by_kind, t.created_by_id "
    "FROM m11_triggers.watchers w JOIN m11_triggers.triggers t "
    "ON t.tenant_id = w.tenant_id AND t.id = w.trigger_id "
    "WHERE w.tenant_id = :tenant AND w.trigger_id = :trigger AND t.kind = 'watcher'"
)
_SEEN = text(
    "SELECT item_key FROM m11_triggers.watcher_seen "
    "WHERE tenant_id = :tenant AND trigger_id = :trigger AND item_key = ANY(:keys)"
).bindparams(bindparam("keys", type_=ARRAY(TEXT)))
_RECORD = text(
    "SELECT status, run_id, max_running, max_starts_per_minute "
    "FROM m11_triggers.record_watcher_firing(:trigger, :key, CAST(:payload AS jsonb))"
)
_OUTCOME = text(
    "UPDATE m11_triggers.trigger_firings SET outcome = :outcome, limit_hit = :limit_hit, "
    "payload = NULL, updated_at = now() WHERE tenant_id = :tenant AND trigger_id = :trigger "
    "AND source = 'watcher' AND firing_key = :key AND outcome = 'pending'"
)
_MARK_SEEN = text(
    "INSERT INTO m11_triggers.watcher_seen (tenant_id, trigger_id, item_key) "
    "VALUES (:tenant, :trigger, :key) ON CONFLICT DO NOTHING"
)
_EVENT = text(
    "INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload) "
    "VALUES (:tenant, :trigger, :type, CAST(:payload AS jsonb))"
)
_POLL_OK = text(
    "UPDATE m11_triggers.watchers SET status = 'active', failures = 0, last_error = NULL, "
    "last_poll_at = now(), next_poll_at = now() + make_interval(secs => interval_s) "
    "WHERE tenant_id = :tenant AND trigger_id = :trigger AND status <> 'stopped'"
)
_POLL_FAILED = text(
    "UPDATE m11_triggers.watchers SET failures = failures + 1, "
    "status = CASE WHEN failures + 1 >= :stopped THEN 'stopped' "
    "WHEN failures + 1 >= :failing THEN 'failing' ELSE status END, "
    "last_error = :error, last_poll_at = now(), "
    "next_poll_at = now() + make_interval(secs => interval_s) "
    "WHERE tenant_id = :tenant AND trigger_id = :trigger AND status <> 'stopped' "
    "RETURNING failures, status"
)
_FINISH = text("SELECT oaf.finish_firing_job(:job, true)")


@dataclass(frozen=True)
class Tick:
    """What one pass did: poll jobs enqueued, polls finished, runs started."""

    enqueued: int = 0
    polled: int = 0
    started: int = 0


@dataclass
class _Job:
    """One poll job's state, from the dequeue to the finish; dropped with the call."""

    id: uuid.UUID
    tenant: uuid.UUID
    trigger: uuid.UUID
    secret: uuid.UUID | None
    #: The connection a connector watcher polls, from the job's binding (P4S-30); ``None`` for the
    #: credential-free sample watcher.
    connection: uuid.UUID | None
    ctx: TenantContext = field(repr=False)
    #: ``kind:id`` of the trigger's creator, read with the watcher row; named in a refusal's log.
    owner: str = "unknown"


class PollFailed(Exception):
    """The poll could not reach or read its source; ``code`` is what the watcher row records."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, default=str)


class WatcherLoop:
    """A16, then each watcher poll job under its own bound credential."""

    def __init__(
        self,
        *,
        worker_engine: AsyncEngine,
        orchestrator: Orchestrator,
        egress: EgressFetch,
        secrets: SecretUse,
        connections: WatcherConnections | None = None,
        batch: int = 50,
    ) -> None:
        # ``oaf_worker``: A16 and the dequeue are granted to it, and under a poll job's credential
        # it reads the watcher, records item firings and seen marks and writes events (0001, 0006).
        self._worker = worker_engine
        self._orchestrator = orchestrator
        self._egress = egress
        self._secrets = secrets
        # Only a connector watcher needs it; a deployment that polls none may leave it unset, and
        # a connector poll then records ``watcher.connection_needs_attention`` rather than failing
        # in a way that reads like the source's fault.
        self._connections = connections
        self._batch = batch

    async def tick(self, request_id: str = "watcher-loop") -> Tick:
        """One pass: enqueue what is due, then poll up to ``batch`` queued watcher jobs."""
        async with no_tenant_transaction(self._worker) as conn:
            enqueued = int((await conn.execute(_ENQUEUE)).scalar_one())
        polled = started = 0
        for _ in range(self._batch):
            job = await self._take(request_id)
            if job is None:
                break
            count = await self._poll(job)
            if count is not None:
                polled += 1
                started += count
        return Tick(enqueued, polled, started)

    async def _take(self, request_id: str) -> _Job | None:
        async with no_tenant_transaction(self._worker) as conn:
            row = (await conn.execute(_TAKE)).one_or_none()
        if row is None:
            return None
        bearer = str(row.credential)
        ctx = TenantContext(
            tenant_id=from_uuid(row.job_tenant_id, "ten"),
            actor=Actor(kind="job", id=from_uuid(row.job_id, "job")),
            credential="job",
            credential_hash=SecretStr(hashlib.sha256(bearer.encode()).hexdigest()),
            source="system",
            request_id=request_id,
        )
        del bearer
        return _Job(
            row.job_id, row.job_tenant_id, row.trigger_id, row.secret_id, row.connection_id, ctx
        )

    async def _poll(self, job: _Job) -> int | None:
        """One poll; the runs it started, or None when it could not be recorded (the lease runs
        out and the job is handed out again)."""
        try:
            async with scoped_transaction(self._worker, job.ctx) as conn:
                watcher = (
                    await conn.execute(_WATCHER, {"tenant": job.tenant, "trigger": job.trigger})
                ).one_or_none()
        except Exception as exc:  # noqa: BLE001 - the lease runs out and the job comes back
            logger.warning("watcher not read: %s", type(exc).__name__)
            return None
        if (
            watcher is None
            or watcher.status == "stopped"
            or not watcher.enabled
            or watcher.disabled_by_suspension
            # A sample watcher polls a URL and a connector watcher a connection; a row with
            # neither is one no poll can be built from, and the table's own check forbids it.
            or (watcher.url is None and watcher.connection_id is None)
        ):
            return 0 if await self._finish(job, None) else None
        try:
            items = await self._fetch(job, watcher)
        except PollFailed as failed:
            return 0 if await self._finish(job, failed.code) else None
        target = TriggerTarget(
            kind=watcher.target_kind, id=watcher.target_id, version=watcher.target_version
        )
        job.owner = owner_of(watcher)
        if connector_for(str(watcher.source)) is not None and watcher.last_poll_at is None:
            # **A connector watcher's first poll records what it finds and starts nothing**
            # (M11 section 2, P4S-30): a watcher created today does not replay a mailbox or a
            # repository's open issues. Every later poll starts a run per item it has not seen.
            #
            # **Connector watchers only**, and deliberately: the sample watcher starts a run for
            # every item of its first poll, which is what the kernel's own M11 suite asserts in
            # ``test_watcher_three_new_items_start_three_runs`` -- it creates a watcher, feeds
            # three items and expects three runs. A feed is published history and a mailbox is
            # not, and widening this rule to both would break that test for a reason nothing in
            # the contract asks for.
            marked = await self._mark_all_seen(job, items)
            return 0 if (marked and await self._finish(job, None)) else None
        started = await self._fire(job, str(watcher.source), items, target, watcher.source_node_id)
        return started if await self._finish(job, None) else None

    async def _mark_all_seen(self, job: _Job, items: list[Item]) -> bool:
        """Record every item of a first poll as seen, in one transaction, starting nothing.

        All of them or none: a partial mark would start runs for the rest on the next poll, which
        is the replay this rule exists to prevent.
        """
        if not items:
            return True
        try:
            async with scoped_transaction(self._worker, job.ctx) as conn:
                for item in items:
                    await conn.execute(
                        _MARK_SEEN,
                        {"tenant": job.tenant, "trigger": job.trigger, "key": item.key},
                    )
        except Exception as exc:  # noqa: BLE001 - the lease runs out and the job comes back
            logger.warning("watcher first poll not recorded: %s", type(exc).__name__)
            return False
        return True

    async def _fetch(self, job: _Job, watcher: Any) -> list[Item]:
        """One poll's items: the sample watcher's URL, or a connector's request (P4S-30).

        A connector's request is built from the connection **M5 answers for this poll's own
        binding** -- its kind, its ``secret_hosts`` and its handle -- so the host a secret may
        reach is the connection's to decide and not this row's. Anything wrong with the connection
        (another kind, a host it does not name, a setting the request needs and it lacks, a handle
        M3 refuses) is ``watcher.connection_needs_attention``: a thing an operator fixes, counted
        apart from a source that simply would not answer.
        """
        source = str(watcher.source)
        connector = connector_for(source)
        info = None
        if connector is None:
            url = str(watcher.url)
            accept = _ACCEPT[source]
        else:
            info = await self._connection(job)
            request_for = self._connector_request(connector, info, watcher.params)
            url, accept = request_for.url, request_for.accept
        try:
            check_watcher_url(url)
        except ApiError:
            raise PollFailed(UNREACHABLE) from None
        injected: dict[str, SecretStr] = {}
        if info is not None:
            # **The handle is the connection's, not the job row's** (M05
            # ``get_watcher_connection``, P4S-30): A16 writes no secret into a connector poll's
            # job, and the poll hands M3 the ``secret_id`` M5 answered for the connection its
            # binding names. So a poll can only ever ask for the secret of that one connection.
            injected = await self._injected(job, info.secret_id)
        elif job.secret is not None:
            injected = await self._injected(job, from_uuid(job.secret, "sec"))
        try:
            request = OutboundRequest(
                method="GET",
                url=url,
                route_kind="watcher",
                headers={"accept": accept},
                injected_headers=injected,
            )
            injected = {}
            answer = await self._egress.proxy_fetch(job.ctx, request)
        except ApiError as exc:
            logger.info("watcher poll refused: %s", exc.code)
            raise PollFailed(UNREACHABLE) from None
        except Exception as exc:  # noqa: BLE001 - unreachable, whatever the cause
            logger.info("watcher poll failed: %s", type(exc).__name__)
            raise PollFailed(UNREACHABLE) from None
        finally:
            # The secret, if any, lives for this one fetch.
            injected = {}
            request = None  # type: ignore[assignment]
        if not 200 <= answer.status < 300:
            # A 3xx is never followed here: M10 checks every hop it follows, and this process
            # makes no request of its own.
            raise PollFailed(UNREACHABLE)
        try:
            if connector is not None:
                return connector.parse(answer.body)
            return parse_feed(answer.body) if source == "rss" else parse_items(answer.body)
        except (SourceUnreadable, ConnectorUnreadable):
            raise PollFailed(UNREACHABLE) from None

    async def _connection(self, job: _Job) -> ConnectionInfo:
        """The connection this poll's **binding** names (M05 ``get_watcher_connection``).

        A revoked, deleted or re-pointed connection is refused by M5 and read here as
        ``watcher.connection_needs_attention``: an operator's job, not a source that failed.
        """
        if self._connections is None or job.connection is None:
            raise PollFailed(NEEDS_ATTENTION)
        try:
            return await self._connections.get_watcher_connection(
                job.ctx, from_uuid(job.connection, "conn")
            )
        except Exception as exc:  # noqa: BLE001 - refused, unavailable or not found
            logger.info("watcher connection not available: %s", type(exc).__name__)
            raise PollFailed(NEEDS_ATTENTION) from None

    def _connector_request(
        self, connector: Connector, info: ConnectionInfo, params: Any
    ) -> ConnectorRequest:
        """This poll's request, or ``watcher.connection_needs_attention``."""
        try:
            return connector.request(info, params if isinstance(params, dict) else {})
        except UnpollableConnector as wrong:
            logger.info("watcher connection cannot be polled: %s", wrong)
            raise PollFailed(NEEDS_ATTENTION) from None

    async def _injected(self, job: _Job, handle: str) -> dict[str, SecretStr]:
        """One secret by handle, as the header M10 injects, for one fetch.

        The handle is the sample watcher's poll job secret or a connector's **connection** secret
        (``_fetch``); either way the value lives in this call's locals, reaches M10 as an injected
        header and is never stored, logged or returned.
        """
        try:
            value = await self._secrets.use_secret(job.ctx, handle, "watcher_poll")
        except Exception as exc:  # noqa: BLE001 - refused or unavailable; nothing was fetched
            logger.info("watcher secret not available: %s", type(exc).__name__)
            raise PollFailed(NEEDS_ATTENTION) from None
        fields = list(value.fields.values())
        del value
        if len(fields) != 1:
            raise PollFailed(NEEDS_ATTENTION)
        return {"authorization": SecretStr("Bearer " + fields.pop().get_secret_value())}

    async def _fire(
        self,
        job: _Job,
        source: str,
        items: list[Item],
        target: TriggerTarget,
        source_node_id: str | None,
    ) -> int:
        """Start a run for each item not seen yet, in order; stop at the first that cannot."""
        if not items:
            return 0
        try:
            async with scoped_transaction(self._worker, job.ctx) as conn:
                seen = set(
                    (
                        await conn.execute(
                            _SEEN,
                            {
                                "tenant": job.tenant,
                                "trigger": job.trigger,
                                "keys": [i.key for i in items],
                            },
                        )
                    ).scalars()
                )
        except Exception as exc:  # noqa: BLE001 - nothing started; the next poll tries again
            logger.warning("watcher seen items not read: %s", type(exc).__name__)
            return 0
        started = 0
        for item in [i for i in items if i.key not in seen][:MAX_NEW_ITEMS_PER_POLL]:
            go_on, ran = await self._fire_one(job, source, item, target, source_node_id)
            started += ran
            if not go_on:
                break
        return started

    async def _fire_one(
        self,
        job: _Job,
        source: str,
        item: Item,
        target: TriggerTarget,
        source_node_id: str | None,
    ) -> tuple[bool, int]:
        """(whether to go on with the next item, runs started)."""
        payload = run_input(source, item)
        try:
            async with scoped_transaction(self._worker, job.ctx) as conn:
                firing = (
                    await conn.execute(
                        _RECORD,
                        {
                            "trigger": job.trigger,
                            "key": item.key,
                            # NULL, not JSON null, marks an item too large to start (0006).
                            "payload": None if payload is None else _json(payload),
                        },
                    )
                ).one()
        except Exception as exc:  # noqa: BLE001 - nothing started; the next poll tries again
            logger.warning("watcher firing not recorded: %s", type(exc).__name__)
            return False, 0
        if firing.status == "seen":
            return True, 0
        if firing.status == "skipped":
            # Over the event payload limit: recorded refused with its reason; seen, never retried.
            logger.info("watcher item skipped: item_too_large")
            await self._mark_started(job, item, None, event=False, outcome=None)
            return True, 0
        if firing.status == "started":
            # The start committed and its seen mark was lost: mark it, start nothing.
            await self._mark_started(job, item, from_uuid(firing.run_id, "run"), event=False)
            return True, 0
        if firing.status != "start" or payload is None:
            return False, 0  # limited (over the per-minute limit) or the trigger is gone
        run_id = from_uuid(firing.run_id, "run")
        limits = TriggerLimits(
            max_running=firing.max_running, max_starts_per_minute=firing.max_starts_per_minute
        )
        trigger_id = from_uuid(job.trigger, "trg")
        try:
            await self._orchestrator.start_triggered_run(
                job.ctx,
                trigger_id,
                M9_KEY_PREFIX + item.key,
                payload,
                limits,
                run_id,
                target,
                source_node_id,
            )
        except ApiError as exc:
            if exc.code == "run.trigger_limit_reached":
                await self._limited(job, item)
            else:
                log_start_refused(logger, "watcher", trigger_id, job.ctx, job.owner, exc)
            return False, 0
        except Exception as exc:  # noqa: BLE001 - lost or failed; the same key retries it
            logger.warning("watcher start failed: %s", type(exc).__name__)
            return False, 0
        return await self._mark_started(job, item, run_id, event=True), 1

    async def _mark_started(
        self,
        job: _Job,
        item: Item,
        run_id: str | None,
        *,
        event: bool,
        outcome: str | None = "started",
    ) -> bool:
        """The firing ``started`` (unless ``outcome`` is None), its event and the seen mark, in
        one transaction."""
        try:
            async with scoped_transaction(self._worker, job.ctx) as conn:
                if outcome is None:
                    await conn.execute(
                        _MARK_SEEN, {"tenant": job.tenant, "trigger": job.trigger, "key": item.key}
                    )
                    return True
                written = await conn.execute(
                    _OUTCOME,
                    {
                        "outcome": "started",
                        "limit_hit": None,
                        "tenant": job.tenant,
                        "trigger": job.trigger,
                        "key": item.key,
                    },
                )
                if event and written.rowcount == 1:
                    await self._event(
                        conn,
                        job,
                        "trigger.trigger.fired",
                        {"firing_key": item.key, "run_id": run_id},
                    )
                await conn.execute(
                    _MARK_SEEN, {"tenant": job.tenant, "trigger": job.trigger, "key": item.key}
                )
        except Exception as exc:  # noqa: BLE001 - the next poll finds the firing and marks it
            logger.warning("watcher item not marked seen: %s", type(exc).__name__)
            return False
        return True

    async def _limited(self, job: _Job, item: Item) -> None:
        """Over ``max_running``: the firing ``limited``, the item left unseen."""
        try:
            async with scoped_transaction(self._worker, job.ctx) as conn:
                written = await conn.execute(
                    _OUTCOME,
                    {
                        "outcome": "limited",
                        "limit_hit": "max_running",
                        "tenant": job.tenant,
                        "trigger": job.trigger,
                        "key": item.key,
                    },
                )
                if written.rowcount == 1:
                    await self._event(
                        conn,
                        job,
                        "trigger.trigger.limited",
                        {"firing_key": item.key, "limit": "max_running"},
                    )
        except Exception as exc:  # noqa: BLE001 - the firing stays pending; the next poll retries
            logger.warning("watcher limit not recorded: %s", type(exc).__name__)

    async def _event(
        self, conn: AsyncConnection, job: _Job, type_: str, payload: dict[str, Any]
    ) -> None:
        await conn.execute(
            _EVENT,
            {
                "tenant": job.tenant,
                "trigger": job.trigger,
                "type": type_,
                "payload": _json({"trigger_id": from_uuid(job.trigger, "trg"), **payload}),
            },
        )

    async def _finish(self, job: _Job, error: str | None) -> bool:
        """The poll on the watcher row, its event, and the finish, in one transaction under the
        job's credential (the finish revokes it)."""
        keys = {"tenant": job.tenant, "trigger": job.trigger}
        try:
            async with scoped_transaction(self._worker, job.ctx) as conn:
                if error is None:
                    await conn.execute(_POLL_OK, keys)
                else:
                    counted = (
                        await conn.execute(
                            _POLL_FAILED,
                            {
                                **keys,
                                "error": error,
                                "failing": WATCHER_FAILING_AFTER,
                                "stopped": WATCHER_STOPPED_AFTER,
                            },
                        )
                    ).one_or_none()
                    if counted is not None and counted.failures == WATCHER_FAILING_AFTER:
                        await self._event(conn, job, "trigger.watcher.failing", {"error": error})
                    if counted is not None and counted.failures == WATCHER_STOPPED_AFTER:
                        reason = error.removeprefix("watcher.")
                        await self._event(conn, job, "trigger.watcher.stopped", {"reason": reason})
                await conn.execute(_FINISH, {"job": job.id})
        except Exception as exc:  # noqa: BLE001 - the lease runs out and the job comes back
            logger.warning("watcher poll not finished: %s", type(exc).__name__)
            return False
        return True


async def serve(loop: WatcherLoop, poll_s: float, stopping: asyncio.Event | None = None) -> None:
    """Tick until asked to stop. One failed pass never ends the loop."""
    own = stopping is None
    stopping = stopping or asyncio.Event()
    if own:
        running = asyncio.get_running_loop()
        for name in (signal.SIGINT, signal.SIGTERM):
            running.add_signal_handler(name, stopping.set)
    while not stopping.is_set():
        try:
            await loop.tick()
        except Exception as exc:  # noqa: BLE001 - logged by type; the next pass tries again
            logger.error("watcher pass failed: %s", type(exc).__name__)
        try:
            await asyncio.wait_for(stopping.wait(), timeout=poll_s)
        except TimeoutError:
            continue
