# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The schedule loop (contract M11 section 2, the firing sequences: *Schedule*).

Two steps, repeated every ``poll_s`` (15 s by default; ADR 0015's backstop poll, there being no
wake-up channel for a clock):

1. **Enqueue**, with no credential: ``oaf.enqueue_due_schedules()`` (A81), as the service's own
   firing login ``oaf_triggers_worker`` (oaf-triggers#24), finds every due schedule across tenants,
   applies the missed-run policy, and writes one firing row and one firing job per slot it fires
   (migration ``0005``). It answers counts only. **No
   tenant id ever passes through this process.**
2. **Fire**, under each job's own credential: ``oaf.dequeue_firing_job('schedule_firing')`` hands
   out one job at a time with a ``job`` credential **bound to that job** (oaf-api#421): its scope is
   the trigger and the key M9 sees, ``schedule:<slot>``. Under that credential this loop reads the
   firing row and the trigger's limits, starts the run with ``M09.start_triggered_run`` and the
   pre-allocated run id, records the outcome on the firing row with its event, and finishes the job
   (``oaf.finish_firing_job``), which revokes the credential, in one transaction.

**Exactly once per slot.** The slot is the firing key at every layer: A81 writes one row per slot,
A169 one job per key, and M9 one run per ``(trigger, key)``. A worker that dies after the start
leaves its job ``taken``; after the lease the job is handed out again with a new credential (the
old one revoked), the start answers the run it already made (``created = false``), and only the
outcome is written again.

**Outcomes.** Started: ``started`` and ``trigger.trigger.fired``. Over ``max_running``: ``limited``
(``max_running``) and ``trigger.trigger.limited``; the slot is not retried. The trigger turned off
or its tenant suspended since the slot was enqueued: ``abandoned``, nothing started. Anything else
(M9 unreachable, an unexpected refusal): the job goes back to the queue with a back-off and the row
stays ``pending``; after ten attempts it is cancelled. **Any failure after the dequeue** -- in the
read, the start, the finish itself, or a cancellation -- sends the job back in a ``finally``, which
revokes its credential: no credential outlives an attempt that did not finish.

**One object per firing.** A job's tenant, credential and payload live in the locals of
``_take_and_fire`` and the ``_Job`` it builds, dropped when it returns (ADR 0014, open bug
class). The bearer value is hashed at once and never logged; logs name exception types only.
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
from oaf_kernel.contracts.m09_orchestrator import TriggerLimits
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_triggers.ports import Orchestrator
from oaf_triggers.refusals import log_start_refused, owner_of
from oaf_triggers.schedules.spec import SCHEDULE_KEY_PREFIX

__all__ = ["DEFAULT_POLL_S", "ScheduleLoop", "Tick", "serve"]

logger = logging.getLogger("oaf_triggers.schedules")

#: How often the loop looks for due slots (contract M11 section 2: "every 15 s").
DEFAULT_POLL_S = 15.0

_DUE = text("SELECT fired, missed, limited FROM oaf.enqueue_due_schedules()")
_TAKE = text(
    "SELECT job_id, job_tenant_id, trigger_id, firing_key, credential "
    "FROM oaf.dequeue_firing_job('schedule_firing')"
)
_FIRING = text(
    "SELECT id, run_id, outcome, payload FROM m11_triggers.trigger_firings "
    "WHERE trigger_id = :trigger AND source = 'schedule' AND firing_key = :key"
)
_TRIGGER = text(
    "SELECT enabled, disabled_by_suspension, max_running, max_starts_per_minute, "
    "target_kind, target_id, target_version, source_node_id, created_by_kind, created_by_id "
    "FROM m11_triggers.triggers WHERE id = :trigger"
)
_RECORD = text(
    "UPDATE m11_triggers.trigger_firings SET outcome = :outcome, limit_hit = :limit_hit, "
    "payload = NULL, updated_at = now() WHERE id = :firing AND outcome = 'pending'"
)
_EVENT = text(
    "INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload) "
    "VALUES (:tenant, :trigger, :type, CAST(:payload AS jsonb))"
)
_FINISH = text("SELECT oaf.finish_firing_job(:job, :ok)")


@dataclass(frozen=True)
class Tick:
    """What one pass did: slots A81 fired, missed-run decisions, slots over the per-minute limit,
    and firing jobs this loop finished (started, limited or abandoned) or sent back."""

    fired: int = 0
    missed: int = 0
    limited: int = 0
    finished: int = 0
    retried: int = 0


@dataclass
class _Job:
    """One firing job's state, from the dequeue to the finish; dropped with the call."""

    id: uuid.UUID
    tenant: uuid.UUID
    trigger: uuid.UUID
    m9_key: str
    row_key: str
    ctx: TenantContext = field(repr=False)


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _context(row: Any, request_id: str) -> TenantContext:
    """The job's own credential as a context: its tenant and its bearer's hash, not the bearer."""
    return TenantContext(
        tenant_id=from_uuid(row.job_tenant_id, "ten"),
        actor=Actor(kind="job", id=from_uuid(row.job_id, "job")),
        credential="job",
        credential_hash=SecretStr(hashlib.sha256(str(row.credential).encode()).hexdigest()),
        source="system",
        request_id=request_id,
    )


def _job(row: Any, request_id: str) -> _Job:
    m9_key = str(row.firing_key)
    if not m9_key.startswith(SCHEDULE_KEY_PREFIX):
        # A169 writes this key from A81 alone; any other shape is a defect, not a slot.
        raise RuntimeError("a schedule firing job without a schedule key")
    return _Job(
        id=row.job_id,
        tenant=row.job_tenant_id,
        trigger=row.trigger_id,
        m9_key=m9_key,
        row_key=m9_key.removeprefix(SCHEDULE_KEY_PREFIX),
        ctx=_context(row, request_id),
    )


class ScheduleLoop:
    """A81, then each schedule firing job under its own bound credential."""

    def __init__(
        self,
        *,
        worker_engine: AsyncEngine,
        orchestrator: Orchestrator,
        batch: int = 100,
    ) -> None:
        # ``oaf_triggers_worker`` (oaf-triggers#24): A81, the dequeue and the finish are granted
        # to it alone, and under a job's credential it reads the firing and its trigger and records
        # the outcome (0007's grants).
        self._worker = worker_engine
        self._orchestrator = orchestrator
        self._batch = batch

    async def tick(self, request_id: str = "schedule-loop") -> Tick:
        """One pass: enqueue what is due, then fire up to ``batch`` queued schedule jobs."""
        async with no_tenant_transaction(self._worker) as conn:
            due = (await conn.execute(_DUE)).one()
        finished = retried = 0
        for _ in range(self._batch):
            try:
                outcome = await self._take_and_fire(request_id)
            except Exception as exc:  # noqa: BLE001 - sent back by _take_and_fire's finally
                logger.warning("schedule firing failed: %s", type(exc).__name__)
                retried += 1
                continue
            if outcome is None:
                break
            if outcome:
                finished += 1
            else:
                retried += 1
        return Tick(due.fired, due.missed, due.limited, finished, retried)

    async def _take_and_fire(self, request_id: str) -> bool | None:
        """Take one job and start its slot's run: ``None`` when the queue is empty, True once
        the job is finished, False when it went back.

        **The dequeue's commit is where the ``finally`` starts.** From the moment a job and its
        credential are handed out, anything but a committed finish -- a malformed row, a failed
        read, a refused or lost start, a failed finish, or a cancellation, even one that lands
        right after the dequeue commits -- sends the job back, which revokes the credential in
        the same statement. A committed finish revoked it itself.
        """
        row: Any = None
        job: _Job | None = None
        finished = False
        try:
            async with no_tenant_transaction(self._worker) as conn:
                row = (await conn.execute(_TAKE)).one_or_none()
            if row is None:
                return None
            job = _job(row, request_id)
            decided = await self._decide(job)
            if decided is not None:
                finished = await self._finish(job, *decided)
        finally:
            if row is not None and not finished:
                await self._send_back(
                    job.ctx if job is not None else _context(row, request_id), row.job_id
                )
        return finished

    async def _decide(
        self, job: _Job
    ) -> tuple[uuid.UUID | None, tuple[str, str | None] | None, str | None] | None:
        """The outcome to record, or ``None`` when the job must go back to the queue."""
        trigger_id = from_uuid(job.trigger, "trg")
        async with scoped_transaction(self._worker, job.ctx) as conn:
            firing = (
                await conn.execute(_FIRING, {"trigger": job.trigger, "key": job.row_key})
            ).one_or_none()
            trigger = (await conn.execute(_TRIGGER, {"trigger": job.trigger})).one_or_none()
        if firing is None or firing.outcome != "pending":
            # Already decided by an earlier attempt (or never written): finish, start nothing.
            return None, None, None
        if trigger is None or not trigger.enabled or trigger.disabled_by_suspension:
            return firing.id, ("abandoned", None), None
        limits = TriggerLimits(
            max_running=trigger.max_running, max_starts_per_minute=trigger.max_starts_per_minute
        )
        run_id = from_uuid(firing.run_id, "run")
        target = TriggerTarget(
            kind=trigger.target_kind, id=trigger.target_id, version=trigger.target_version
        )
        try:
            await self._orchestrator.start_triggered_run(
                job.ctx,
                trigger_id,
                job.m9_key,
                dict(firing.payload or {}),
                limits,
                run_id,
                target,
                trigger.source_node_id,
            )
        except ApiError as exc:
            if exc.code == "run.trigger_limit_reached":
                return firing.id, ("limited", "max_running"), None
            log_start_refused(logger, "schedule", trigger_id, job.ctx, owner_of(trigger), exc)
            return None  # the same key retries the same run
        return firing.id, ("started", None), run_id

    async def _finish(
        self,
        job: _Job,
        firing: uuid.UUID | None,
        outcome: tuple[str, str | None] | None,
        run_id: str | None = None,
    ) -> bool:
        """The outcome, its event and the finish, in one transaction under the job's credential."""
        try:
            async with scoped_transaction(self._worker, job.ctx) as conn:
                if firing is not None and outcome is not None:
                    await self._record(conn, job, firing, outcome, run_id)
                await conn.execute(_FINISH, {"job": job.id, "ok": True})
        except Exception as exc:  # noqa: BLE001 - the caller's finally sends it back
            logger.warning("schedule firing not finished: %s", type(exc).__name__)
            return False
        return True

    async def _record(
        self,
        conn: AsyncConnection,
        job: _Job,
        firing: uuid.UUID,
        outcome: tuple[str, str | None],
        run_id: str | None,
    ) -> None:
        state, limit = outcome
        written = await conn.execute(
            _RECORD, {"firing": firing, "outcome": state, "limit_hit": limit}
        )
        if written.rowcount != 1:
            return  # decided meanwhile; its event was written then
        trigger_id = from_uuid(job.trigger, "trg")
        event: tuple[str, dict[str, Any]] | None = None
        if state == "started":
            event = ("trigger.trigger.fired", {"firing_key": job.row_key, "run_id": run_id})
        elif state == "limited":
            event = ("trigger.trigger.limited", {"firing_key": job.row_key, "limit": limit})
        if event is not None:
            await conn.execute(
                _EVENT,
                {
                    "tenant": job.tenant,
                    "trigger": job.trigger,
                    "type": event[0],
                    "payload": _json({"trigger_id": trigger_id, **event[1]}),
                },
            )

    async def _send_back(self, ctx: TenantContext, job_id: uuid.UUID) -> None:
        """Back to the queue with a back-off; ``oaf.finish_firing_job`` revokes the credential.

        Tried twice. If neither attempt commits, the credential still dies with its lease (15
        minutes) and is revoked outright when the dequeue hands the job out again.
        """
        for attempt in (1, 2):
            try:
                async with scoped_transaction(self._worker, ctx) as conn:
                    await conn.execute(_FINISH, {"job": job_id, "ok": False})
                return
            except Exception as exc:  # noqa: BLE001 - logged by type; the lease bounds it
                logger.warning(
                    "schedule firing not sent back (attempt %d): %s", attempt, type(exc).__name__
                )


async def serve(loop: ScheduleLoop, poll_s: float, stopping: asyncio.Event | None = None) -> None:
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
            logger.error("schedule pass failed: %s", type(exc).__name__)
        try:
            await asyncio.wait_for(stopping.wait(), timeout=poll_s)
        except TimeoutError:
            continue
