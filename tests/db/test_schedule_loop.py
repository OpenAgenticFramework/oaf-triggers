# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The schedule loop end to end against the migrated database (oaf-triggers#2, oaf-api#421).

``ScheduleLoop.tick`` runs A81 with no credential, then takes each schedule firing job through
``oaf.dequeue_firing_job`` and starts its run under the job's own credential. M9 here is a stand-in
that refuses exactly what the real ``start_triggered_run`` refuses (oaf-orchestrator's
``_require_firing_of``): a credential that is not a live ``job`` of the caller's tenant, bound to a
firing of **this** trigger and, when its binding names one, this firing key. So a start that gets
through was made with the credential M1 bound to that slot's job, and nothing else.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import TriggeredRunRef, TriggerLimits, TriggerResponse
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import create_engine
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_triggers.schedules import loop as loop_module
from oaf_triggers.schedules.loop import ScheduleLoop
from tests.db.admin_support import (
    AGENT_PIN,
    login_url,
    pinned_node,
    pinned_target,
    plant_node,
    repin,
)
from tests.db.test_schedules import events, firings, jobs, plant_schedule
from tests.dbfixtures import SCHEMA, Rows

# The schedule loop's own login (oaf-triggers#24): A81, the dequeue and the finish are its alone.
FIRING_LOGIN = "oaf_triggers_worker"

FIRING_KINDS = {"webhook_firing", "schedule_firing", "watcher_poll", "email_firing", "test_firing"}


@dataclass
class Start:
    trigger_id: str
    firing_key: str
    input: dict[str, Any]
    run_id: str
    max_running: int
    target: TriggerTarget


@dataclass
class BoundM9:
    """``start_triggered_run`` with the real one's credential check and its replay rule."""

    su: psycopg.Connection
    starts: list[Start] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    runs: dict[tuple[str, str], str] = field(default_factory=dict)
    refuse_with: str | None = None
    unreachable: bool = False
    nodes: list[str | None] = field(default_factory=list)  # each checked start's source node

    def _check(
        self,
        ctx: TenantContext,
        trigger_id: str,
        firing_key: str,
        target: TriggerTarget,
        source_node_id: str | None,
    ) -> None:
        row = self.su.execute(
            "SELECT kind, tenant_id, bound_source_kind, bound_scope FROM oaf.credentials "
            "WHERE hash = %s AND NOT revoked AND expires_at > now()",
            (ctx.credential_hash.get_secret_value(),),
        ).fetchone()
        scope = {} if row is None else (row[3] or {})
        if (
            row is None
            or row[0] != "job"
            or from_uuid(row[1], "ten") != ctx.tenant_id
            or row[2] not in FIRING_KINDS
            or scope.get("trigger_id") != str(to_uuid(trigger_id, "trg"))
            or ("firing_key" in scope and scope["firing_key"] != firing_key)
            # Only what the bound trigger's row pins (oaf-kernel#216).
            or target != pinned_target(self.su, trigger_id)
            # ... at the row's node (oaf-orchestrator#104).
            or source_node_id != pinned_node(self.su, trigger_id)
        ):
            self.refused.append(firing_key)
            raise ApiError("auth.forbidden", status=403)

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
        if self.unreachable:
            raise ConnectionError("orchestrator unreachable")
        self._check(ctx, trigger_id, firing_key, target, source_node_id)
        self.nodes.append(source_node_id)
        if self.refuse_with is not None:
            raise ApiError(self.refuse_with, status=429)
        seen = self.runs.get((trigger_id, firing_key))
        if seen is not None:
            return TriggeredRunRef(run_id=seen, created=False)
        self.runs[(trigger_id, firing_key)] = run_id
        self.starts.append(Start(trigger_id, firing_key, input, run_id, limits.max_running, target))
        return TriggeredRunRef(run_id=run_id, created=True)

    async def await_trigger_response(
        self, ctx: TenantContext, trigger_id: str, run_id: str, timeout_s: float
    ) -> TriggerResponse | None:
        raise AssertionError("a schedule firing never waits for a response")


@pytest.fixture
async def worker_engine() -> AsyncIterator[AsyncEngine]:
    engine = create_engine(login_url(FIRING_LOGIN))
    try:
        yield engine
    finally:
        await engine.dispose()


def _clear_queue(su: psycopg.Connection) -> None:
    """Earlier tests' schedule jobs are not this test's to fire."""
    su.execute(
        "UPDATE oaf.jobs SET state = 'cancelled' WHERE kind = 'schedule_firing' "
        "AND state IN ('queued', 'taken')"
    )


def _due_now(rows: Rows, tenant: uuid.UUID, **kwargs: Any) -> uuid.UUID:
    return plant_schedule(
        rows,
        tenant,
        next_fire_at="now() - interval '5 seconds'",
        every_minutes=None,
        daily_at="00:00",
        **kwargs,
    )


def _credential_states(su: psycopg.Connection, trigger: uuid.UUID) -> list[tuple[Any, ...]]:
    return su.execute(
        "SELECT c.bound_source_kind, c.bound_scope, c.revoked FROM oaf.credentials c "
        "JOIN oaf.jobs q ON q.id = c.bound_source_id WHERE q.trigger_id = %s",
        (trigger,),
    ).fetchall()


async def test_a_schedule_firing_starts_its_run_under_the_slots_bound_credential(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine
) -> None:
    _clear_queue(su)
    tenant = rows.tenant()
    trigger = _due_now(rows, tenant, max_starts_per_minute=60)
    m9 = BoundM9(su)
    tick = await ScheduleLoop(worker_engine=worker_engine, orchestrator=m9).tick()

    assert tick.fired >= 1 and tick.finished >= 1
    [(key, outcome, _, payload)] = firings(su, trigger)
    run = su.execute(
        f"SELECT run_id FROM {SCHEMA}.trigger_firings WHERE trigger_id = %s", (trigger,)
    ).fetchone()
    assert run is not None
    [start] = [s for s in m9.starts if s.trigger_id == from_uuid(trigger, "trg")]
    assert (start.firing_key, start.input, start.run_id, start.max_running) == (
        f"schedule:{key}",
        {"slot": key},
        from_uuid(run[0], "run"),
        10,
    )
    assert (outcome, payload) == ("started", None)
    [fired] = events(su, trigger, "trigger.trigger.fired")
    assert fired == {
        "trigger_id": from_uuid(trigger, "trg"),
        "firing_key": key,
        "run_id": start.run_id,
    }
    assert jobs(su, trigger) == [(tenant, "schedule_firing", f"schedule:{key}", "done")]
    # The job's one credential was bound to the slot, and the finish revoked it.
    [(kind, scope, revoked)] = _credential_states(su, trigger)
    assert kind == "schedule_firing" and revoked
    assert scope == {"trigger_id": str(trigger), "firing_key": f"schedule:{key}"}
    assert m9.refused == []


async def test_a_schedule_firing_starts_the_target_the_trigger_pins(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine
) -> None:
    """oaf-kernel#216: the slot's start names the trigger row's pin."""
    _clear_queue(su)
    trigger = _due_now(rows, rows.tenant())
    repin(su, trigger, AGENT_PIN)
    m9 = BoundM9(su)
    await ScheduleLoop(worker_engine=worker_engine, orchestrator=m9).tick()
    [start] = [s for s in m9.starts if s.trigger_id == from_uuid(trigger, "trg")]
    assert start.target == AGENT_PIN
    assert m9.refused == []


async def test_a_schedule_firing_starts_at_the_trigger_rows_node(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine
) -> None:
    """oaf-orchestrator#104: the slot's start names the row's ``source_node_id``; the stand-in M9
    refuses any other node."""
    _clear_queue(su)
    trigger = _due_now(rows, rows.tenant())
    plant_node(su, trigger, "nightly")
    m9 = BoundM9(su)
    await ScheduleLoop(worker_engine=worker_engine, orchestrator=m9).tick()
    assert [s for s in m9.starts if s.trigger_id == from_uuid(trigger, "trg")]
    assert m9.nodes == ["nightly"]
    assert m9.refused == []


async def test_a_retaken_job_starts_nothing_twice(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine
) -> None:
    """The worker died after M9 started the run and before the finish: the job comes back after
    its lease with a new credential, the start answers the run it already made, and the slot has
    one run."""
    _clear_queue(su)
    tenant = rows.tenant()
    trigger = _due_now(rows, tenant)
    m9 = BoundM9(su)
    loop = ScheduleLoop(worker_engine=worker_engine, orchestrator=m9)
    await loop.tick()
    # Put the job back as a lapsed lease would leave it, and the row as before its outcome.
    su.execute(
        "UPDATE oaf.jobs SET state = 'taken', lease_until = now() - interval '10 seconds' "
        "WHERE trigger_id = %s",
        (trigger,),
    )
    su.execute(
        f"UPDATE {SCHEMA}.trigger_firings SET outcome = 'pending' WHERE trigger_id = %s",
        (trigger,),
    )
    await loop.tick()
    assert len([s for s in m9.starts if s.trigger_id == from_uuid(trigger, "trg")]) == 1
    assert [f[1] for f in firings(su, trigger)] == ["started"]
    states = _credential_states(su, trigger)
    assert len(states) == 2 and all(revoked for _, _, revoked in states)


async def test_a_slot_at_max_running_is_limited_and_not_retried(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine
) -> None:
    _clear_queue(su)
    tenant = rows.tenant()
    trigger = _due_now(rows, tenant)
    m9 = BoundM9(su, refuse_with="run.trigger_limit_reached")
    await ScheduleLoop(worker_engine=worker_engine, orchestrator=m9).tick()
    [(key, outcome, _, _)] = firings(su, trigger)
    assert outcome == "limited"
    [event] = events(su, trigger, "trigger.trigger.limited")
    assert event == {
        "trigger_id": from_uuid(trigger, "trg"),
        "firing_key": key,
        "limit": "max_running",
    }
    assert [j[3] for j in jobs(su, trigger)] == ["done"]


async def test_an_unreachable_m9_leaves_the_slot_pending_and_queued_again(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine
) -> None:
    _clear_queue(su)
    tenant = rows.tenant()
    trigger = _due_now(rows, tenant)
    m9 = BoundM9(su, unreachable=True)
    tick = await ScheduleLoop(worker_engine=worker_engine, orchestrator=m9).tick()
    assert tick.retried >= 1
    assert [f[1] for f in firings(su, trigger)] == ["pending"]
    [(_, _, _, state)] = jobs(su, trigger)
    assert state == "queued"
    [(_, _, revoked)] = _credential_states(su, trigger)
    assert revoked  # sent back: the attempt's credential is dead, the next gets its own


async def test_a_trigger_turned_off_after_its_slot_was_queued_starts_nothing(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine
) -> None:
    _clear_queue(su)
    tenant = rows.tenant()
    trigger = _due_now(rows, tenant)
    m9 = BoundM9(su)
    loop = ScheduleLoop(worker_engine=worker_engine, orchestrator=m9)
    # A81 alone, then the trigger is turned off, then the jobs are taken.
    with psycopg.connect(login_url(FIRING_LOGIN).replace("+psycopg", "")) as conn:
        conn.execute("SELECT * FROM oaf.enqueue_due_schedules()")
        conn.commit()
    su.execute(f"UPDATE {SCHEMA}.triggers SET enabled = false WHERE id = %s", (trigger,))
    await loop.tick()
    assert m9.starts == [] or all(s.trigger_id != from_uuid(trigger, "trg") for s in m9.starts)
    assert [f[1] for f in firings(su, trigger)] == ["abandoned"]
    assert [j[3] for j in jobs(su, trigger)] == ["done"]


async def test_a_schedule_credential_is_refused_for_another_trigger_and_another_slot(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine
) -> None:
    """The slot's credential, taken off its job, presented for another trigger of the same
    tenant or another slot of its own trigger: M9 refuses both (the binding names its trigger
    and its key), and neither run exists."""
    _clear_queue(su)
    tenant = rows.tenant()
    trigger = _due_now(rows, tenant)
    other = _due_now(rows, tenant)
    with psycopg.connect(login_url(FIRING_LOGIN).replace("+psycopg", "")) as conn:
        conn.execute("SELECT * FROM oaf.enqueue_due_schedules()")
        taken = conn.execute(
            "SELECT job_id, job_tenant_id, trigger_id, firing_key, credential "
            "FROM oaf.dequeue_firing_job('schedule_firing')"
        ).fetchone()
        conn.commit()
    assert taken is not None
    import hashlib

    from oaf_kernel.context import Actor
    from pydantic import SecretStr

    ctx = TenantContext(
        tenant_id=from_uuid(taken[1], "ten"),
        actor=Actor(kind="job", id=from_uuid(taken[0], "job")),
        credential="job",
        credential_hash=SecretStr(hashlib.sha256(taken[4].encode()).hexdigest()),
        source="system",
        request_id="t",
    )
    m9 = BoundM9(su)
    own_trigger = from_uuid(taken[2], "trg")
    foreign = from_uuid(other if taken[2] == trigger else trigger, "trg")
    for trigger_id, key in (
        (foreign, taken[3]),
        (own_trigger, "schedule:2030-01-01T00:00:00Z"),
        (own_trigger, "delivery:" + taken[3].removeprefix("schedule:")),
    ):
        with pytest.raises(ApiError) as refused:
            await m9.start_triggered_run(
                ctx,
                trigger_id,
                key,
                {},
                TriggerLimits(max_running=10),
                "run_" + "0" * 32,
                # Each trigger's own pin, so the refusal is the binding's, never the target's.
                pinned_target(su, trigger_id),
                pinned_node(su, trigger_id),
            )
        assert refused.value.code == "auth.forbidden"
    assert m9.starts == []
    # Control: its own trigger and its own slot.
    ref = await m9.start_triggered_run(
        ctx,
        own_trigger,
        taken[3],
        {},
        TriggerLimits(max_running=10),
        "run_" + "1" * 32,
        pinned_target(su, own_trigger),
        pinned_node(su, own_trigger),
    )
    assert ref.created


def _job_state(su: psycopg.Connection, trigger: uuid.UUID) -> list[tuple[Any, ...]]:
    return su.execute(
        "SELECT q.state, c.revoked FROM oaf.jobs q LEFT JOIN oaf.credentials c "
        "ON c.bound_source_id = q.id WHERE q.trigger_id = %s",
        (trigger,),
    ).fetchall()


async def test_a_failed_finish_sends_the_job_back_and_revokes_its_credential(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine, monkeypatch: Any
) -> None:
    """Planted: the run starts, then recording its outcome fails, so the finish transaction rolls
    back. The ``finally`` sends the job back, and that revokes the credential: no credential
    outlives an attempt that did not finish."""
    _clear_queue(su)
    tenant = rows.tenant()
    trigger = _due_now(rows, tenant)

    async def broken(*_: Any, **__: Any) -> None:
        raise RuntimeError("planted: the outcome write fails")

    monkeypatch.setattr(ScheduleLoop, "_record", broken)
    m9 = BoundM9(su)
    tick = await ScheduleLoop(worker_engine=worker_engine, orchestrator=m9).tick()
    assert tick.retried >= 1
    assert _job_state(su, trigger) == [("queued", True)]
    assert [f[1] for f in firings(su, trigger)] == ["pending"]


@pytest.mark.parametrize("failure", [RuntimeError, asyncio.CancelledError])
async def test_any_failure_after_the_dequeue_revokes_the_credential(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine, failure: type[BaseException]
) -> None:
    """Planted: M9's client raises something that is not an answer, or the task is cancelled
    mid-start. Either way the job is back in the queue and its credential is dead."""
    _clear_queue(su)
    tenant = rows.tenant()
    trigger = _due_now(rows, tenant)

    class Raising(BoundM9):
        async def start_triggered_run(self, *args: Any, **kwargs: Any) -> TriggeredRunRef:
            raise failure("planted")

    loop = ScheduleLoop(worker_engine=worker_engine, orchestrator=Raising(su))
    if failure is asyncio.CancelledError:
        with pytest.raises(asyncio.CancelledError):
            await loop.tick()
    else:
        await loop.tick()
    assert _job_state(su, trigger) == [("queued", True)]


async def test_a_slot_queued_before_its_tenant_was_suspended_starts_nothing(
    su: psycopg.Connection, rows: Rows, worker_engine: AsyncEngine
) -> None:
    """The definers refuse a tenant that is not active (A81 fires nothing for it, covered in
    test_schedules); a slot already queued when the tenant is suspended is cancelled by the
    dequeue, so the service never starts it, and no credential is minted for it."""
    _clear_queue(su)
    tenant = rows.tenant()
    trigger = _due_now(rows, tenant)
    with psycopg.connect(login_url(FIRING_LOGIN).replace("+psycopg", "")) as conn:
        conn.execute("SELECT * FROM oaf.enqueue_due_schedules()")
        conn.commit()
    su.execute("UPDATE oaf.tenant_links SET state = 'suspended' WHERE tenant_id = %s", (tenant,))
    m9 = BoundM9(su)
    await ScheduleLoop(worker_engine=worker_engine, orchestrator=m9).tick()
    assert m9.starts == [] or all(s.trigger_id != from_uuid(trigger, "trg") for s in m9.starts)
    assert _job_state(su, trigger) == [("cancelled", None)]


@pytest.mark.parametrize("failure", [RuntimeError, asyncio.CancelledError])
async def test_a_failure_right_after_the_dequeue_commits_sends_the_job_back(
    su: psycopg.Connection,
    rows: Rows,
    worker_engine: AsyncEngine,
    monkeypatch: Any,
    failure: type[BaseException],
) -> None:
    """Planted: the dequeue has committed (job taken, credential minted), and the very next step
    -- reading the row into a job -- raises or is cancelled. The job is back in the queue and its
    credential is revoked; M9 was never called."""
    _clear_queue(su)
    tenant = rows.tenant()
    trigger = _due_now(rows, tenant)

    def broken(*_: Any) -> Any:
        raise failure("planted after the dequeue")

    monkeypatch.setattr(loop_module, "_job", broken)
    m9 = BoundM9(su)
    loop = ScheduleLoop(worker_engine=worker_engine, orchestrator=m9)
    if failure is asyncio.CancelledError:
        with pytest.raises(asyncio.CancelledError):
            await loop.tick()
    else:
        await loop.tick()
    assert _job_state(su, trigger) == [("queued", True)]
    assert m9.starts == [] or all(s.trigger_id != from_uuid(trigger, "trg") for s in m9.starts)
