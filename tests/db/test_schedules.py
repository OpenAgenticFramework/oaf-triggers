# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Schedules (oaf-triggers#2): the slot arithmetic in SQL, and A81 ``oaf.enqueue_due_schedules``.

A81 takes no argument and computes each next slot itself, so the kernel's Python rules
(``next_slot``, ``last_slot_at_or_before``; the same ones ``FakeTriggers`` and the administration
service use) are written again in migration ``0005``. The first part holds the two to the same
answers, instant by instant, over both 2026 changes of America/Santiago and a few other shapes.

The second part runs A81 as the schedule loop's login (``oaf_triggers_worker``, oaf-triggers#24)
with no credential, against planted schedules whose
``next_fire_at`` stands where a running loop, a restart or three hours of downtime would leave it.
The database's own clock decides "now", so each test plants relative to it.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import psycopg
import pytest
from oaf_kernel.contracts.m11_triggers import (
    ScheduleSpec,
    last_slot_at_or_before,
    next_slot,
    slot_key,
)

from tests.dbfixtures import SCHEMA, Rows

SANTIAGO = "America/Santiago"
# 2026: clocks go back at 24:00 on Saturday 4 April (23:00-24:00 happens twice) and forward at
# 24:00 on Saturday 5 September (00:00-01:00 on Sunday 6 September never happens).
FALL_BACK = datetime(2026, 4, 4, 12, 0, tzinfo=UTC)
SPRING_FORWARD = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)

SQL_NEXT = f"SELECT {SCHEMA}.next_slot(%s, %s, %s, %s, %s)"
SQL_LAST = f"SELECT {SCHEMA}.last_slot(%s, %s, %s, %s, %s)"
SQL_COUNT = f"SELECT {SCHEMA}.count_slots(%s, %s, %s, %s, %s, %s)"
DUE = "SELECT fired, missed, limited FROM oaf.enqueue_due_schedules()"


def _args(spec: ScheduleSpec) -> tuple[Any, ...]:
    return (spec.cron, spec.every_minutes, spec.daily_at, spec.time_zone)


def sql_next(su: psycopg.Connection, spec: ScheduleSpec, after: datetime) -> datetime:
    row = su.execute(SQL_NEXT, (*_args(spec), after)).fetchone()
    assert row is not None
    return row[0]  # type: ignore[no-any-return]


def sql_last(su: psycopg.Connection, spec: ScheduleSpec, at: datetime) -> datetime | None:
    row = su.execute(SQL_LAST, (*_args(spec), at)).fetchone()
    assert row is not None
    return row[0]  # type: ignore[no-any-return]


def walk(su: psycopg.Connection, spec: ScheduleSpec, start: datetime, n: int) -> list[datetime]:
    """``n`` consecutive slots after ``start``, by the database."""
    out, at = [], start
    for _ in range(n):
        at = sql_next(su, spec, at)
        out.append(at)
    return out


def kernel_walk(spec: ScheduleSpec, start: datetime, n: int) -> list[datetime]:
    out, at = [], start
    for _ in range(n):
        at = next_slot(spec, at)
        out.append(at)
    return out


SHAPES = [
    ScheduleSpec(time_zone=SANTIAGO, daily_at="09:00"),
    ScheduleSpec(time_zone=SANTIAGO, daily_at="00:30"),
    ScheduleSpec(time_zone=SANTIAGO, daily_at="23:30"),
    ScheduleSpec(time_zone=SANTIAGO, cron="30 23 * * *"),
    ScheduleSpec(time_zone=SANTIAGO, cron="*/20 0-1 * * *"),
    ScheduleSpec(time_zone=SANTIAGO, cron="0 9 1 * 1"),
    ScheduleSpec(time_zone="Europe/Madrid", cron="15 2 * 3,4,9,10 0"),
    ScheduleSpec(time_zone="Australia/Lord_Howe", daily_at="02:15"),
    ScheduleSpec(time_zone="UTC", every_minutes=7),
]


@pytest.mark.parametrize("spec", SHAPES, ids=lambda s: f"{s.cron or s.daily_at or s.every_minutes}")
@pytest.mark.parametrize("start", [FALL_BACK, SPRING_FORWARD], ids=["april", "september"])
def test_sql_slots_are_the_kernels(su: psycopg.Connection, spec: ScheduleSpec, start: datetime):
    """Instant for instant, forwards and backwards, across each 2026 change of the zone."""
    count = 12 if spec.every_minutes or spec.cron else 5
    begin = start - timedelta(days=2)
    expected = kernel_walk(spec, begin, count)
    assert walk(su, spec, begin, count) == expected
    for slot in expected:
        assert sql_last(su, spec, slot) == last_slot_at_or_before(spec, slot)
        assert sql_last(su, spec, slot - timedelta(seconds=1)) == last_slot_at_or_before(
            spec, slot - timedelta(seconds=1)
        )
    row = su.execute(SQL_COUNT, (*_args(spec), begin, expected[-1])).fetchone()
    assert row is not None and row[0] == count


def test_schedule_fires_at_local_time_across_dst_change(su: psycopg.Connection) -> None:
    """A daily 09:00 America/Santiago schedule fires at 09:00 local on both sides of each 2026
    change: the UTC instant moves by an hour, the wall time does not."""
    spec = ScheduleSpec(time_zone=SANTIAGO, daily_at="09:00")
    zone = ZoneInfo(SANTIAGO)
    for start in (FALL_BACK, SPRING_FORWARD):
        slots = walk(su, spec, start - timedelta(days=2), 5)
        assert {(s.astimezone(zone).hour, s.astimezone(zone).minute) for s in slots} == {(9, 0)}
        assert len({s.astimezone(UTC).hour for s in slots}) == 2  # the offset changed mid-walk


def test_nonexistent_and_repeated_local_times_fire_once(su: psycopg.Connection) -> None:
    """A daily 00:30 schedule on the night the clock skips past 00:30 (6 September) fires
    nowhere in the gap and once on each other night; a daily 23:30 on the night 23:30 happens
    twice (4 April) fires once, at its first occurrence. Never two firings on one night."""
    zone = ZoneInfo(SANTIAGO)
    skipped = walk(
        su,
        ScheduleSpec(time_zone=SANTIAGO, daily_at="00:30"),
        SPRING_FORWARD - timedelta(days=2),
        4,
    )
    nights = [s.astimezone(zone).date() for s in skipped]
    assert len(nights) == len(set(nights))
    assert datetime(2026, 9, 6).date() not in nights  # the wall time did not exist that night
    assert all((s.astimezone(zone).hour, s.astimezone(zone).minute) == (0, 30) for s in skipped)

    repeated = walk(
        su, ScheduleSpec(time_zone=SANTIAGO, daily_at="23:30"), FALL_BACK - timedelta(days=2), 4
    )
    nights = [s.astimezone(zone).date() for s in repeated]
    assert len(nights) == len(set(nights))
    on_the_night = [s for s in repeated if s.astimezone(zone).date() == datetime(2026, 4, 4).date()]
    assert len(on_the_night) == 1
    assert on_the_night[0] == datetime(2026, 4, 5, 2, 30, tzinfo=UTC)  # the first 23:30 (-03)


# --- A81 ------------------------------------------------------------------------------------------


def plant_schedule(
    rows: Rows,
    tenant: uuid.UUID,
    *,
    next_fire_at: str,
    every_minutes: int | None = 60,
    daily_at: str | None = None,
    cron: str | None = None,
    time_zone: str = "UTC",
    missed: str = "run_once",
    enabled: bool = True,
    suspended_by_tenant: bool = False,
    max_starts_per_minute: int = 60,
) -> uuid.UUID:
    """A schedule trigger whose next slot stands at ``next_fire_at`` (an SQL expression)."""
    trigger = uuid.uuid4()
    rows.su.execute(
        f"INSERT INTO {SCHEMA}.triggers (tenant_id, id, kind, target_kind, target_id, "
        "target_version, enabled, disabled_by_suspension, max_starts_per_minute, created_by_kind, "
        "created_by_id) VALUES (%s, %s, 'schedule', 'diagnostic', 'diagnostic', 1, %s, %s, %s, "
        "'user', 'usr_planted')",
        (tenant, trigger, enabled, suspended_by_tenant, max_starts_per_minute),
    )
    rows.su.execute(
        f"INSERT INTO {SCHEMA}.schedules (tenant_id, trigger_id, every_minutes, daily_at, cron, "
        f"time_zone, missed, next_fire_at) VALUES (%s, %s, %s, %s, %s, %s, %s, {next_fire_at})",
        (tenant, trigger, every_minutes, daily_at, cron, time_zone, missed),
    )
    return trigger


def firings(su: psycopg.Connection, trigger: uuid.UUID) -> list[tuple[Any, ...]]:
    return su.execute(
        f"SELECT firing_key, outcome, slot, payload FROM {SCHEMA}.trigger_firings "
        "WHERE trigger_id = %s ORDER BY slot",
        (trigger,),
    ).fetchall()


def jobs(su: psycopg.Connection, trigger: uuid.UUID) -> list[tuple[Any, ...]]:
    return su.execute(
        "SELECT tenant_id, kind, firing_key, state FROM oaf.jobs WHERE trigger_id = %s "
        "ORDER BY firing_key",
        (trigger,),
    ).fetchall()


def events(su: psycopg.Connection, trigger: uuid.UUID, type_: str) -> list[Any]:
    return [
        r[0]
        for r in su.execute(
            f"SELECT payload FROM {SCHEMA}.outbox WHERE trigger_id = %s AND type = %s",
            (trigger, type_),
        ).fetchall()
    ]


def schedule_row(su: psycopg.Connection, trigger: uuid.UUID) -> tuple[Any, ...]:
    row = su.execute(
        f"SELECT next_fire_at > now(), last_fired_slot FROM {SCHEMA}.schedules "
        "WHERE trigger_id = %s",
        (trigger,),
    ).fetchone()
    assert row is not None
    return tuple(row)


def due(firing: psycopg.Connection) -> tuple[int, int, int]:
    row = firing.execute(DUE).fetchone()
    assert row is not None
    return tuple(row)  # type: ignore[return-value]


ON_TIME = "date_trunc('hour', now()) + interval '0 seconds'"


def test_due_schedules_found_across_tenants_by_definer_only(
    su: psycopg.Connection, firing: psycopg.Connection, app: psycopg.Connection, rows: Rows
) -> None:
    """Two tenants' due slots, one call with no credential: each firing row and each job is in
    its own trigger's tenant, which A81 read from the schedule row, never from the caller. The
    administration login may not call it."""
    a, b = rows.tenant(), rows.tenant()
    slot = "now() - interval '10 seconds'"
    trig_a = plant_schedule(rows, a, next_fire_at=slot, every_minutes=None, daily_at="00:00")
    trig_b = plant_schedule(rows, b, next_fire_at=slot, every_minutes=None, daily_at="00:00")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app.execute(DUE)
    fired, _, _ = due(firing)
    assert fired >= 2
    for tenant, trigger in ((a, trig_a), (b, trig_b)):
        [(key, outcome, _, payload)] = firings(su, trigger)
        assert outcome == "pending" and payload == {"slot": key}
        assert jobs(su, trigger) == [(tenant, "schedule_firing", f"schedule:{key}", "queued")]
        owner = su.execute(
            f"SELECT tenant_id FROM {SCHEMA}.trigger_firings WHERE trigger_id = %s", (trigger,)
        ).fetchone()
        assert owner == (tenant,)


def test_an_on_time_slot_fires_once_and_the_schedule_moves_on(
    su: psycopg.Connection, firing: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    trigger = plant_schedule(
        rows,
        tenant,
        next_fire_at="now() - interval '5 seconds'",
        every_minutes=None,
        daily_at="00:00",
    )
    row = su.execute(
        f"SELECT next_fire_at FROM {SCHEMA}.schedules WHERE trigger_id = %s", (trigger,)
    ).fetchone()
    assert row is not None
    slot = row[0]
    due(firing)
    [(key, outcome, fired_slot, _)] = firings(su, trigger)
    assert (key, outcome, fired_slot) == (slot_key(slot), "pending", slot)
    assert schedule_row(su, trigger) == (True, slot)
    assert events(su, trigger, "trigger.schedule.missed") == []
    due(firing)
    assert len(firings(su, trigger)) == 1


def test_schedule_slot_never_fires_twice_after_restart(
    su: psycopg.Connection, firing: psycopg.Connection, rows: Rows
) -> None:
    """A loop that comes back believing it got less far than it did -- ``next_fire_at`` put
    back on a slot already fired -- starts nothing: the firing key is the slot."""
    tenant = rows.tenant()
    trigger = plant_schedule(
        rows,
        tenant,
        next_fire_at="now() - interval '5 seconds'",
        every_minutes=None,
        daily_at="00:00",
    )
    row = su.execute(
        f"SELECT next_fire_at FROM {SCHEMA}.schedules WHERE trigger_id = %s", (trigger,)
    ).fetchone()
    assert row is not None
    due(firing)
    su.execute(
        f"UPDATE {SCHEMA}.schedules SET next_fire_at = %s WHERE trigger_id = %s", (row[0], trigger)
    )
    due(firing)
    assert len(firings(su, trigger)) == 1
    assert len(jobs(su, trigger)) == 1
    # And A169 itself keeps one job per key even if asked again.
    su.execute(f"DELETE FROM {SCHEMA}.trigger_firings WHERE trigger_id = %s", (trigger,))
    su.execute(
        f"UPDATE {SCHEMA}.schedules SET next_fire_at = %s WHERE trigger_id = %s", (row[0], trigger)
    )
    due(firing)
    assert len(jobs(su, trigger)) == 1


def test_schedule_after_downtime_runs_once(
    su: psycopg.Connection, firing: psycopg.Connection, rows: Rows
) -> None:
    """After 3 hours down an hourly ``run_once`` schedule fires once, for the latest slot, and
    says how many it slept through."""
    tenant = rows.tenant()
    trigger = plant_schedule(
        rows, tenant, next_fire_at="date_trunc('hour', now()) - interval '2 hours'"
    )
    _, missed, _ = due(firing)
    assert missed >= 1
    [(key, outcome, slot, _)] = firings(su, trigger)
    latest = su.execute("SELECT date_trunc('hour', now())").fetchone()
    assert latest is not None and slot == latest[0] and key == slot_key(latest[0])
    assert len(jobs(su, trigger)) == 1
    [event] = events(su, trigger, "trigger.schedule.missed")
    assert event["slots_missed"] == 3 and event["policy"] == "run_once" and event["ran"] is True
    assert schedule_row(su, trigger)[0] is True


def test_schedule_after_downtime_skips_when_set(
    su: psycopg.Connection, firing: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    trigger = plant_schedule(
        rows, tenant, next_fire_at="date_trunc('hour', now()) - interval '2 hours'", missed="skip"
    )
    due(firing)
    assert firings(su, trigger) == []
    assert jobs(su, trigger) == []
    [event] = events(su, trigger, "trigger.schedule.missed")
    assert (event["slots_missed"], event["policy"], event["ran"]) == (3, "skip", False)
    assert schedule_row(su, trigger) == (True, None)


def test_a_turned_off_or_suspended_trigger_fires_nothing_and_keeps_no_backlog(
    su: psycopg.Connection, firing: psycopg.Connection, rows: Rows
) -> None:
    """Off, off by a suspension, or its tenant suspended: no firing, no job, no missed event, and
    the schedule moves past now, so turning it back on never fires the hours it was off."""
    active, suspended = rows.tenant(), rows.tenant("suspended")
    past = "date_trunc('hour', now()) - interval '2 hours'"
    planted = [
        plant_schedule(rows, active, next_fire_at=past, enabled=False),
        plant_schedule(rows, active, next_fire_at=past, enabled=False, suspended_by_tenant=True),
        plant_schedule(rows, suspended, next_fire_at=past),
    ]
    due(firing)
    for trigger in planted:
        assert firings(su, trigger) == []
        assert jobs(su, trigger) == []
        assert events(su, trigger, "trigger.schedule.missed") == []
        assert schedule_row(su, trigger) == (True, None)


def test_a_slot_over_the_per_minute_limit_is_recorded_limited(
    su: psycopg.Connection, firing: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    trigger = plant_schedule(
        rows,
        tenant,
        next_fire_at="now() - interval '5 seconds'",
        every_minutes=None,
        daily_at="00:00",
        max_starts_per_minute=1,
    )
    su.execute(
        f"INSERT INTO {SCHEMA}.trigger_firings (tenant_id, trigger_id, source, firing_key, run_id) "
        "VALUES (%s, %s, 'test', 'earlier', gen_random_uuid())",
        (tenant, trigger),
    )
    _, _, limited = due(firing)
    assert limited >= 1
    scheduled = [f for f in firings(su, trigger) if f[2] is not None]
    assert [f[1] for f in scheduled] == ["limited"]
    assert jobs(su, trigger) == []
    [event] = events(su, trigger, "trigger.trigger.limited")
    assert event["limit"] == "max_starts_per_minute"


def test_firing_binding_answers_the_key_m9_sees(
    su: psycopg.Connection, worker: psycopg.Connection, rows: Rows
) -> None:
    """A97 answers each firing's key with its source, the key the handlers send M9, which M1's
    A95 writes into the credential's scope (M01 amendment item 2)."""
    tenant = rows.tenant()
    trigger = plant_schedule(rows, tenant, next_fire_at=ON_TIME)
    firing = su.execute(
        f"INSERT INTO {SCHEMA}.trigger_firings (tenant_id, trigger_id, source, firing_key, run_id) "
        "VALUES (%s, %s, 'delivery', 'abc', gen_random_uuid()) RETURNING id",
        (tenant, trigger),
    ).fetchone()
    assert firing is not None
    found = worker.execute(
        "SELECT tenant_id, trigger_id, firing_key FROM oaf.firing_binding(%s)", (firing[0],)
    ).fetchall()
    assert found == [(tenant, trigger, "delivery:abc")]


def test_the_shared_worker_login_runs_no_schedule_step(
    worker: psycopg.Connection, firing: psycopg.Connection
) -> None:
    """oaf-triggers#24: A81, A16, the watcher's item firing, the firing-job dequeue and its finish
    are the schedule and watcher loops' own login's. ``oaf_worker``, which four services share,
    holds none of them any more."""
    for statement in (
        DUE,
        "SELECT * FROM oaf.enqueue_watcher_polls()",
        "SELECT * FROM m11_triggers.record_watcher_firing(gen_random_uuid(), 'k', '{}'::jsonb)",
        "SELECT * FROM oaf.dequeue_firing_job('schedule_firing')",
        "SELECT * FROM oaf.dequeue_firing_job('watcher_poll')",
        "SELECT oaf.finish_firing_job(gen_random_uuid(), true)",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            worker.execute(statement)
    due(firing)  # control: the loop's login runs A81


# --- oaf-triggers#13: one row's arithmetic cannot end the batch -----------------------------------

# Every way the schedule arithmetic refuses, each measured to raise SQLSTATE 22023 on a bootstrapped
# database, and each reachable: a zone this server's tz data does not carry, a cron whose next slot
# is past next_slot's 401-day scan (`0 0 29 2 *` validates at creation inside 400 days and then
# computes a following slot four years out), and a cron the slot reader rejects outright.
UNUSABLE = [
    pytest.param({"cron": None, "every_minutes": None, "daily_at": "00:00",
                  "time_zone": "Mars/Olympus"}, id="zone-this-server-does-not-know"),
    pytest.param({"cron": "0 0 29 2 *", "every_minutes": None, "daily_at": None},
                 id="cron-whose-next-slot-is-past-the-scan"),
    pytest.param({"cron": "nonsense", "every_minutes": None, "daily_at": None},
                 id="cron-the-slot-reader-refuses"),
]


@pytest.mark.parametrize("unusable", UNUSABLE)
def test_one_unusable_schedule_does_not_stop_another_tenants(
    su: psycopg.Connection, firing: psycopg.Connection, rows: Rows, unusable: dict[str, Any]
) -> None:
    """A81 takes up to 500 due rows across every tenant in one call. Before 0014 a row whose
    arithmetic raised aborted the whole call, and `ORDER BY next_fire_at` put that row first on
    every later call too, so no tenant's schedules fired again until somebody found it by hand.

    The unusable row is planted **due earlier** than the healthy one, so it is reached first. What
    this asserts is the healthy tenant's firing, not merely that the call returned: a call that
    returned having fired nothing would pass an exception check and still be the defect."""
    broken_tenant, healthy_tenant = rows.tenant(), rows.tenant()
    broken = plant_schedule(
        rows, broken_tenant, next_fire_at="now() - interval '20 seconds'", **unusable
    )
    healthy = plant_schedule(
        rows,
        healthy_tenant,
        next_fire_at="now() - interval '10 seconds'",
        every_minutes=None,
        daily_at="00:00",
    )

    fired, _, _ = due(firing)

    assert fired >= 1, "the healthy tenant's slot did not fire"
    [(key, outcome, _, payload)] = firings(su, healthy)
    assert outcome == "pending" and payload == {"slot": key}
    assert jobs(su, healthy) == [(healthy_tenant, "schedule_firing", f"schedule:{key}", "queued")]
    assert firings(su, broken) == [], "the unusable schedule fired something"
    assert jobs(su, broken) == [], "the unusable schedule queued a job"


@pytest.mark.parametrize("unusable", UNUSABLE)
def test_an_unusable_schedule_is_put_an_hour_out_and_counts_for_nothing(
    su: psycopg.Connection, firing: psycopg.Connection, rows: Rows, unusable: dict[str, Any]
) -> None:
    """The row is pushed forward so it leaves the due set, which is what stops it heading every
    later batch. It must also count for nothing: the per-row block is a subtransaction, so its
    writes are rolled back while `fired`, `missed` and `limited` are plpgsql variables a rollback
    does not touch -- a row that raised after counting itself would leave the count standing."""
    tenant = rows.tenant()
    trigger = plant_schedule(
        rows, tenant, next_fire_at="now() - interval '20 seconds'", **unusable
    )

    assert due(firing) == (0, 0, 0)

    pushed, last_slot = su.execute(
        f"SELECT next_fire_at > now() + interval '50 minutes', last_fired_slot "
        f"FROM {SCHEMA}.schedules WHERE trigger_id = %s",
        (trigger,),
    ).fetchone()
    assert pushed, "the unusable row stayed in the due set and would head the next batch too"
    assert last_slot is None
    assert events(su, trigger, "trigger.schedule.missed") == []


def test_a_database_level_failure_still_ends_the_call(
    su: psycopg.Connection, firing: psycopg.Connection, rows: Rows
) -> None:
    """The per-row block catches `invalid_parameter_value` and nothing else, so the three
    arithmetic refusals above are skipped while a fault that is about the database rather than
    about one tenant's cron still fails the call. A batch that swallowed those would skip rows and
    report that it had run.

    Proven by making a write inside the loop fail: `oaf.jobs` gains a trigger that raises
    `serialization_failure`, which a correct handler does not catch."""
    tenant = rows.tenant()
    plant_schedule(
        rows, tenant, next_fire_at="now() - interval '10 seconds'", every_minutes=None,
        daily_at="00:00",
    )
    su.execute(
        "CREATE FUNCTION pg_temp_refuse() RETURNS trigger LANGUAGE plpgsql AS "
        "$$ BEGIN RAISE EXCEPTION 'planted' USING ERRCODE = '40001'; END $$"
    )
    su.execute(
        "CREATE TRIGGER planted_refusal BEFORE INSERT ON oaf.jobs "
        "FOR EACH ROW EXECUTE FUNCTION pg_temp_refuse()"
    )
    try:
        with pytest.raises(psycopg.errors.SerializationFailure):
            firing.execute(DUE).fetchone()
    finally:
        firing.rollback()
        su.execute("DROP TRIGGER planted_refusal ON oaf.jobs")
        su.execute("DROP FUNCTION pg_temp_refuse()")
