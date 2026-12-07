# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's outbox reader and event-job definer for M13's alerts (0004, oaf-triggers#16).

What each part proves:

* the reader hands over ``(seq, event_id, event_type, subject_id, xact)``; the subject is the
  stopped watcher's ``trg_`` id, taken from the row's ``trigger_id``, and NULL for any other type;
* it still reads whole finished transactions: an open transaction's event is held back and not
  skipped;
* both definers refuse every login but ``oaf_worker``, with or without a tenant credential; since
  0008 (oaf-triggers#27) ``oaf_app`` holds no grant on either, so the catalogue refuses it before
  the body's gate is reached (``test_event_definers`` has the two-tenant sweep);
* the event job takes its tenant from M11's own row, never from the caller's scope.
"""

import uuid

import psycopg
import pytest
from psycopg.types.json import Jsonb

from tests.dbfixtures import SCHEMA, Rows, connect, require_database, scoped

READ = f"SELECT * FROM {SCHEMA}.read_outbox(%s, %s)"
ENQUEUE = f"SELECT {SCHEMA}.enqueue_event_job(%s, %s)"


def plant(
    su: psycopg.Connection, tenant: uuid.UUID, trigger: uuid.UUID, event_type: str
) -> uuid.UUID:
    row = su.execute(
        f"INSERT INTO {SCHEMA}.outbox (tenant_id, trigger_id, type, payload) "
        "VALUES (%s, %s, %s, %s) RETURNING id",
        (tenant, trigger, event_type, Jsonb({"trigger_id": "trg_not_this", "reason": "x"})),
    ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def xact_of(su: psycopg.Connection, event: uuid.UUID) -> int:
    row = su.execute(
        f"SELECT xact::text::bigint FROM {SCHEMA}.outbox WHERE id = %s", (event,)
    ).fetchone()
    assert row is not None
    return int(row[0])


def read(worker: psycopg.Connection, after: int) -> list[tuple[object, ...]]:
    cur = worker.execute(READ, (after, 1000))
    assert [c.name for c in cur.description or ()] == [
        "seq",
        "event_id",
        "event_type",
        "subject_id",
        "xact",
    ]
    return [tuple(r) for r in cur.fetchall()]


def test_a_stopped_watcher_names_its_trigger_and_nothing_else_does(
    worker: psycopg.Connection, su: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    trigger = uuid.uuid4()
    stopped = plant(su, tenant, trigger, "trigger.watcher.stopped")
    other = plant(su, tenant, trigger, "trigger.trigger.created")
    found = {r[1]: r for r in read(worker, xact_of(su, stopped) - 1)}
    assert found[stopped][3] == "trg_" + trigger.hex
    assert found[other][3] is None
    assert found[stopped][4] == xact_of(su, stopped)


def test_an_open_transaction_is_not_passed_and_not_skipped(
    worker: psycopg.Connection, su: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    url, _ = require_database()
    with psycopg.connect(url) as slow:
        held = uuid.uuid4()
        slow.execute(
            f"INSERT INTO {SCHEMA}.outbox (id, tenant_id, trigger_id, type, payload) "
            "VALUES (%s, %s, %s, 'trigger.watcher.stopped', '{}')",
            (held, tenant, uuid.uuid4()),
        )
        later = plant(su, tenant, uuid.uuid4(), "trigger.watcher.stopped")
        floor = xact_of(su, later) - 1000
        first = read(worker, floor)
        assert held not in {r[1] for r in first}
        assert later not in {r[1] for r in first}, "a later transaction passed an open one"
        cursor = max([int(r[4]) for r in first], default=floor)  # type: ignore[call-overload]
        slow.commit()
    seen = [r[1] for r in read(worker, cursor)]
    assert held in seen and later in seen
    assert seen.index(held) < seen.index(later)


@pytest.mark.parametrize("statement", ["read", "enqueue"])
@pytest.mark.parametrize("with_credential", [False, True])
def test_a_tenant_login_is_refused_both_definers(
    app: psycopg.Connection, rows: Rows, statement: str, with_credential: bool
) -> None:
    query, params = (READ, (0, 10)) if statement == "read" else (ENQUEUE, (uuid.uuid4(), "m13"))
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        if with_credential:
            tenant = rows.tenant()
            caller = rows.credential("session", tenant=tenant)
            with scoped(app, caller.hash, tenant):
                app.execute(query, params)
        else:
            app.execute(query, params)


def test_the_tenant_login_holds_no_grant_on_the_reader(app: psycopg.Connection) -> None:
    """0008 took 0002's grant on the reader from ``oaf_app``, so the refusal above is the
    catalogue's, not the body's gate: the message is Postgres's, not the definer's."""
    with pytest.raises(psycopg.errors.InsufficientPrivilege) as refused:
        app.execute(READ, (0, 10))
    assert "permission denied for function read_outbox" in str(refused.value)


def test_the_event_job_takes_its_tenant_from_the_event_and_not_from_the_caller(
    su: psycopg.Connection, rows: Rows
) -> None:
    owner, caller_tenant = rows.tenant(), rows.tenant()
    event = plant(su, owner, uuid.uuid4(), "trigger.watcher.stopped")
    caller = rows.credential("job", tenant=caller_tenant)
    try:
        with connect("oaf_worker") as worker:
            with scoped(worker, caller.hash, caller_tenant):
                job = worker.execute(ENQUEUE, (event, "m13")).fetchone()
            assert job is not None
            found = su.execute(
                "SELECT tenant_id, consumer, event_id FROM oaf.jobs WHERE id = %s", (job[0],)
            ).fetchone()
            assert found == (owner, "m13", event)
            # One job per consumer and event: a second enqueue answers the first.
            with worker.transaction():
                again = worker.execute(ENQUEUE, (event, "m13")).fetchone()
            assert again == job
    finally:
        su.execute("DELETE FROM oaf.jobs WHERE event_id = %s", (event,))


def test_the_event_job_refuses_an_unknown_event(worker: psycopg.Connection) -> None:
    with pytest.raises(psycopg.errors.NoDataFound):
        worker.execute(ENQUEUE, (uuid.uuid4(), "m13"))


def test_the_event_job_owner_reads_two_columns_of_the_outbox(su: psycopg.Connection) -> None:
    row = su.execute(
        "SELECT has_column_privilege('m11_triggers_event_jobs', 'm11_triggers.outbox', "
        "'payload', 'SELECT'), has_column_privilege('m11_triggers_event_jobs', "
        "'m11_triggers.outbox', 'tenant_id', 'SELECT'), rolbypassrls, rolcanlogin "
        "FROM pg_roles WHERE rolname = 'm11_triggers_event_jobs'"
    ).fetchone()
    assert row == (False, True, True, False)
