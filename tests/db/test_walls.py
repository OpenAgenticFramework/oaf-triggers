# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The walls, measured as walls: rows planted outside them, read through them.

Every count is the database's answer inside a transaction scoped to one credential, read as
``oaf_app`` (which holds ``SELECT`` on every table here, asserted), so a zero is the policy's and
not a missing privilege's. Each refusal has a control beside it that sees the row, so a zero is
never an empty table.
"""

import secrets
import uuid

import psycopg
import pytest

from tests.dbfixtures import SCHEMA, Planted, Rows, scoped

#: Every tenant table, and the login whose SELECT reads it here. The outbox has no reader login
#: (R38: only A76 reads it), so its wall is measured on INSERT below.
READ_AS = {
    "triggers": "app",
    "webhook_endpoints": "app",
    "schedules": "app",
    "watchers": "app",
    "watcher_seen": "worker",
    "trigger_firings": "app",
    "oaf_internal_idempotency": "app",
    # oaf-triggers#6 (0011): an email trigger's address; the intake job reads it.
    "email_addresses": "app",
}
TABLES = (
    "triggers",
    "webhook_endpoints",
    "schedules",
    "watchers",
    "watcher_seen",
    "trigger_firings",
    "outbox",
    "oaf_internal_idempotency",
    "email_addresses",
)

#: The catalogue's tenant tables: row-level security on and a policy calling the tenant function.
CATALOGUE_TENANT_TABLES = """
SELECT DISTINCT c.relname
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_policy p ON p.polrelid = c.oid
 WHERE n.nspname = %s AND c.relkind = 'r' AND c.relrowsecurity
   AND COALESCE(pg_get_expr(p.polqual, p.polrelid), '') LIKE '%%oaf.current_tenant()%%'
 ORDER BY 1
"""


def plant_everything(su: psycopg.Connection, rows: Rows, tenant: uuid.UUID) -> Planted:
    """One row in every tenant table for one webhook trigger; answers that trigger."""
    hook = rows.webhook(tenant)
    t = hook.trigger
    su.execute(
        f"INSERT INTO {SCHEMA}.schedules (tenant_id, trigger_id, every_minutes, time_zone, "
        "next_fire_at) VALUES (%s, %s, 5, 'UTC', now())",
        (tenant, t),
    )
    su.execute(
        f"INSERT INTO {SCHEMA}.watchers (tenant_id, trigger_id, source, url, interval_s) "
        "VALUES (%s, %s, 'rss', 'https://example.invalid/feed', 60)",
        (tenant, t),
    )
    su.execute(
        f"INSERT INTO {SCHEMA}.watcher_seen (tenant_id, trigger_id, item_key) VALUES (%s, %s, 'k')",
        (tenant, t),
    )
    su.execute(
        f"INSERT INTO {SCHEMA}.trigger_firings (tenant_id, trigger_id, source, firing_key, "
        "run_id) VALUES (%s, %s, 'delivery', 'planted', gen_random_uuid())",
        (tenant, t),
    )
    su.execute(
        f"INSERT INTO {SCHEMA}.outbox (tenant_id, trigger_id, type, payload) "
        "VALUES (%s, %s, 'trigger.trigger.created', '{}'::jsonb)",
        (tenant, t),
    )
    su.execute(
        f"INSERT INTO {SCHEMA}.email_addresses (tenant_id, trigger_id, local_part) "
        "VALUES (%s, %s, %s)",
        (tenant, t, "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(20))),
    )
    su.execute(
        f"INSERT INTO {SCHEMA}.oaf_internal_idempotency (tenant_id, service, operation, key, "
        "actor_id, request_hash, response_json) VALUES (%s, 'p', 'p', 'p', 'usr_p', 'p', '{}')",
        (tenant,),
    )
    return hook


def counts(
    app: psycopg.Connection, worker: psycopg.Connection, credential_hash: str, tenant: uuid.UUID
) -> dict[str, int]:
    found = {}
    for table, login in READ_AS.items():
        conn = app if login == "app" else worker
        with scoped(conn, credential_hash, tenant):
            row = conn.execute(f"SELECT count(*) FROM {SCHEMA}.{table}").fetchone()
            assert row is not None
            found[table] = row[0]
    return found


def test_the_catalogue_finds_exactly_these_tenant_tables(su: psycopg.Connection) -> None:
    found = [r[0] for r in su.execute(CATALOGUE_TENANT_TABLES, (SCHEMA,)).fetchall()]
    assert found == sorted(TABLES)


def test_every_tenant_table_is_enabled_and_forced_with_its_named_policies(
    su: psycopg.Connection,
) -> None:
    for table in TABLES:
        row = su.execute(
            "SELECT c.relrowsecurity, c.relforcerowsecurity FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = %s AND c.relname = %s",
            (SCHEMA, table),
        ).fetchone()
        assert row == (True, True), table
        policies = su.execute(
            "SELECT policyname, cmd FROM pg_policies WHERE schemaname = %s AND tablename = %s "
            "ORDER BY policyname",
            (SCHEMA, table),
        ).fetchall()
        if table == "triggers":
            assert policies == [("tenant_read", "SELECT"), ("tenant_wall", "ALL")]
        elif table == "oaf_internal_idempotency":
            assert policies == [("oaf_internal_idempotency_tenant", "ALL")]
        else:
            assert policies == [("tenant_wall", "ALL")], table


def test_each_reading_login_holds_select(su: psycopg.Connection) -> None:
    """So every zero below is the policy's answer, not a missing privilege's."""
    for table, login in READ_AS.items():
        row = su.execute(
            "SELECT has_table_privilege(%s, %s, 'SELECT')", (f"oaf_{login}", f"{SCHEMA}.{table}")
        ).fetchone()
        assert row == (True,), table
    for login in ("oaf_app", "oaf_worker"):
        row = su.execute(
            "SELECT has_table_privilege(%s, %s, 'SELECT')", (login, f"{SCHEMA}.outbox")
        ).fetchone()
        assert row == (False,), login


def test_a_file_link_sees_no_row_of_its_own_tenant(
    su: psycopg.Connection, app: psycopg.Connection, worker: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    plant_everything(su, rows, tenant)
    session = rows.credential("session", tenant=tenant)
    link = rows.credential("file_link", tenant=tenant)

    assert counts(app, worker, session.hash, tenant) == dict.fromkeys(READ_AS, 1)
    assert counts(app, worker, link.hash, tenant) == dict.fromkeys(READ_AS, 0)


def test_a_file_link_writes_no_event(
    su: psycopg.Connection, app: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    session = rows.credential("session", tenant=tenant)
    link = rows.credential("file_link", tenant=tenant)
    insert = (
        f"INSERT INTO {SCHEMA}.outbox (tenant_id, trigger_id, type, payload) "
        "VALUES (%s, %s, 'trigger.trigger.updated', '{}'::jsonb)"
    )
    with scoped(app, session.hash, tenant):
        app.execute(insert, (tenant, hook.trigger))
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with scoped(app, link.hash, tenant):
            app.execute(insert, (tenant, hook.trigger))


def test_a_job_reads_its_trigger_and_firings_and_no_endpoint_or_schedule(
    su: psycopg.Connection, app: psycopg.Connection, worker: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    plant_everything(su, rows, tenant)
    job = rows.credential("job", tenant=tenant)

    seen = counts(app, worker, job.hash, tenant)
    assert seen["triggers"] == 1
    assert seen["trigger_firings"] == 1
    assert seen["watchers"] == 1
    assert seen["watcher_seen"] == 1
    assert seen["webhook_endpoints"] == 0
    assert seen["schedules"] == 0


def test_a_job_writes_no_trigger(
    su: psycopg.Connection, app: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    rows.webhook(tenant)
    job = rows.credential("job", tenant=tenant)
    session = rows.credential("session", tenant=tenant)

    with scoped(app, job.hash, tenant):
        changed = app.execute(f"UPDATE {SCHEMA}.triggers SET enabled = false").rowcount
    assert changed == 0
    with scoped(app, session.hash, tenant):
        changed = app.execute(f"UPDATE {SCHEMA}.triggers SET enabled = enabled").rowcount
    assert changed == 1


def test_a_job_cannot_insert_an_endpoint(
    su: psycopg.Connection, app: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    su.execute(f"DELETE FROM {SCHEMA}.webhook_endpoints WHERE trigger_id = %s", (hook.trigger,))
    job = rows.credential("job", tenant=tenant)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with scoped(app, job.hash, tenant):
            app.execute(
                f"INSERT INTO {SCHEMA}.webhook_endpoints (tenant_id, id, trigger_id, hook_token, "
                "auth_mode) VALUES (%s, gen_random_uuid(), %s, %s, 'signature')",
                (tenant, hook.trigger, "x" * 43),
            )


def test_another_tenant_sees_nothing(
    su: psycopg.Connection, app: psycopg.Connection, worker: psycopg.Connection, rows: Rows
) -> None:
    mine = rows.tenant()
    theirs = rows.tenant()
    plant_everything(su, rows, mine)
    other = rows.credential("session", tenant=theirs)
    assert counts(app, worker, other.hash, theirs) == dict.fromkeys(READ_AS, 0)
