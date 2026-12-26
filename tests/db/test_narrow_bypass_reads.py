# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""0015: the owners that bypass the tenant wall read only the columns their bodies name
(OpenAgenticFramework#229).

Two halves. The reads are exactly the ones listed here, from the catalogue and by attempting one
that is not. And every body these owners hold still runs, on rows it finds: Postgres checks a
statement's columns when it starts, so a column left out of the grant fails the call. The other
suites in this directory run each body's other branches on the same grants.
"""

import uuid
from typing import Any

import psycopg
import pytest

from tests.db.test_bound_trigger_target import bound_job, scope_of
from tests.db.test_event_definers import xact_of
from tests.db.test_inbound_email import set_domain
from tests.db.test_lifecycle import Outbox, outbox
from tests.db.test_schedules import plant_schedule
from tests.db.test_walls import plant_everything
from tests.db.test_watchers import _poll_credential
from tests.dbfixtures import DEFINER, SCHEMA, Rows, connect, scoped

__all__ = ["outbox"]

READER = "m11_triggers_outbox_reader"
EVENT_JOBS = "m11_triggers_event_jobs"
PURGE = "oaf_purge"

# Written out by hand and not taken from the migration, which could be wrong too.
READS: dict[str, dict[str, set[str]]] = {
    DEFINER: {
        "triggers": {
            "tenant_id",
            "id",
            "kind",
            "target_kind",
            "target_id",
            "target_version",
            "source_node_id",
            "enabled",
            "disabled_by_suspension",
            "max_running",
            "max_starts_per_minute",
        },
        "webhook_endpoints": {
            "tenant_id",
            "id",
            "trigger_id",
            "hook_token",
            "auth_mode",
            "header_key_hash",
            "secret_id",
            "response_mode",
            "timeout_s",
        },
        "schedules": {
            "tenant_id",
            "trigger_id",
            "cron",
            "every_minutes",
            "daily_at",
            "time_zone",
            "missed",
            "next_fire_at",
            "last_fired_slot",
        },
        "watchers": {
            "tenant_id",
            "trigger_id",
            "connection_id",
            "interval_s",
            "status",
            "next_poll_at",
        },
        "watcher_seen": {"tenant_id", "trigger_id", "item_key"},
        "trigger_firings": {
            "tenant_id",
            "id",
            "trigger_id",
            "source",
            "firing_key",
            "run_id",
            "outcome",
            "limit_hit",
            "bound_txid",
            "credential_expires_at",
            "fired_at",
            "admissions",
        },
        "email_addresses": {"tenant_id", "trigger_id", "local_part", "sender_allowlist"},
        "inbound_email_settings": {"mail_domain"},
    },
    READER: {"outbox": {"seq", "id", "trigger_id", "type", "xact"}},
    EVENT_JOBS: {"outbox": {"id", "tenant_id"}},
    PURGE: {
        "triggers": {"tenant_id"},
        "webhook_endpoints": {"tenant_id"},
        "schedules": {"tenant_id"},
        "watchers": {"tenant_id"},
        "watcher_seen": {"tenant_id"},
        "trigger_firings": {"tenant_id"},
        "outbox": {"tenant_id"},
    },
}


@pytest.mark.parametrize("owner", sorted(READS))
def test_each_owner_reads_exactly_the_columns_its_bodies_name(
    su: psycopg.Connection, owner: str
) -> None:
    found: dict[str, set[str]] = {}
    for table, column in su.execute(
        "SELECT c.relname, a.attname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid "
        "WHERE c.relnamespace = %s::regnamespace AND c.relkind IN ('r', 'p') AND a.attnum > 0 "
        "AND NOT a.attisdropped AND has_column_privilege(%s, c.oid, a.attnum, 'SELECT')",
        (SCHEMA, owner),
    ).fetchall():
        found.setdefault(table, set()).add(column)
    assert found == READS[owner]


@pytest.mark.parametrize(
    ("owner", "refused", "allowed"),
    [
        (DEFINER, "payload FROM m11_triggers.trigger_firings", "outcome"),
        (DEFINER, "url FROM m11_triggers.watchers", "status"),
        (DEFINER, "* FROM m11_triggers.triggers", "enabled"),
        (READER, "payload FROM m11_triggers.outbox", "type"),
        (PURGE, "payload FROM m11_triggers.trigger_firings", "tenant_id"),
        (PURGE, "local_part FROM m11_triggers.email_addresses", None),
    ],
)
def test_an_owner_is_refused_a_column_no_body_of_its_names(
    su: psycopg.Connection, owner: str, refused: str, allowed: str | None
) -> None:
    su.execute(f"SET SESSION AUTHORIZATION {owner}")
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="permission denied for table"):
        su.execute(f"SELECT {refused}")
    if allowed is not None:
        su.execute(f"SELECT {allowed} FROM {refused.partition(' FROM ')[2]}")


def test_every_body_of_these_owners_runs_on_its_narrow_reads(
    su: psycopg.Connection, rows: Rows, outbox: Outbox, run_committed: str
) -> None:
    ran: set[str] = set()

    def run(conn: psycopg.Connection, signature: str, *args: Any) -> list[tuple[Any, ...]]:
        name, _, types = signature.partition("(")
        assert len(args) == len([t for t in types.rstrip(")").split(",") if t])
        ran.add(signature)
        return conn.execute(
            f"SELECT * FROM {name}({', '.join(['%s'] * len(args))})", args
        ).fetchall()

    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    with (
        connect("oaf_worker", autocommit=True) as worker,
        connect("oaf_app", autocommit=True) as app,
        connect("oaf_triggers_worker", autocommit=True) as firing,
        connect("oaf_triggers_maintenance", autocommit=True) as maintenance,
    ):
        # The webhook: resolved, started, its firing read back and closed.
        found = run(worker, "oaf.resolve_webhook_endpoint(text)", hook.token)
        assert [r[0] for r in found] == [hook.endpoint]
        started = run(
            worker, "oaf.enqueue_webhook_firing(uuid,text,jsonb)", hook.endpoint, "k1", "{}"
        )
        assert started[0][0] == "start"
        firing_id = started[0][1]
        assert run(worker, "oaf.firing_binding(uuid)", firing_id)[0][:2] == (tenant, hook.trigger)
        assert len(run(worker, "oaf.firing_outcome(uuid)", firing_id)) == 1

        # The test button, and the trigger a firing's job is bound to.
        session = rows.credential("session", tenant=tenant)
        with scoped(app, session.hash, tenant):
            assert len(run(app, "oaf.enqueue_trigger_run(uuid,text)", hook.trigger, "b1")) == 1
        job = bound_job(rows, tenant, scope_of(hook.trigger))
        with scoped(app, job, tenant):
            assert run(app, "oaf.bound_trigger_target()")[0][0] == hook.trigger

        # The schedule loop: a slot missed long ago, so both the event and the firing are written.
        schedule = plant_schedule(
            rows, tenant, next_fire_at="date_trunc('hour', now()) - interval '3 hours'"
        )
        assert run(firing, "oaf.enqueue_due_schedules()")[0][0] >= 1
        assert su.execute(
            f"SELECT count(*) FROM {SCHEMA}.trigger_firings WHERE trigger_id = %s", (schedule,)
        ).fetchone() == (1,)

        # The watcher loop: a poll, then an item under the poll's own credential.
        watcher = plant_trigger(su, tenant, "watcher")
        su.execute(
            f"INSERT INTO {SCHEMA}.watchers (tenant_id, trigger_id, source, url, interval_s, "
            "next_poll_at) VALUES (%s, %s, 'rss', 'https://example.invalid/feed', 60, "
            "now() - interval '1 minute')",
            (tenant, watcher),
        )
        assert run(firing, "oaf.enqueue_watcher_polls()")[0][0] >= 1
        poll, _job = _poll_credential(firing, tenant, watcher)
        with scoped(firing, poll, tenant):
            item = run(
                firing,
                "m11_triggers.record_watcher_firing(uuid,text,jsonb)",
                watcher,
                "a" * 64,
                "{}",
            )
            assert "start" in item[0]

        # The mail listener.
        mailbox = plant_trigger(su, tenant, "email")
        local = "a" * 20
        su.execute(
            f"INSERT INTO {SCHEMA}.email_addresses (tenant_id, trigger_id, local_part, "
            "sender_allowlist) VALUES (%s, %s, %s, ARRAY['a@example.test'])",
            (tenant, mailbox, local),
        )
        set_domain(su, "example.com")
        try:
            address = "oaf.resolve_email_address(text,text)"
            assert run(firing, address, local, "a@example.test") == [("accept",)]
            assert run(firing, address, local, "b@example.test") == [("sender_not_allowed",)]
            assert run(
                firing,
                "oaf.enqueue_email_intake(text,text,text,bytea)",
                local,
                "m1",
                "a@example.test",
                b"hello",
            ) == [("queued",)]
        finally:
            set_domain(su, None)

        # The event worker.
        (event,) = su.execute(
            f"SELECT id FROM {SCHEMA}.outbox WHERE tenant_id = %s LIMIT 1", (tenant,)
        ).fetchone() or (None,)
        assert event is not None, "the missed schedule wrote no event"
        read = run(worker, f"{SCHEMA}.read_outbox(bigint,integer)", xact_of(su, event) - 1, 1000)
        assert event in [r[1] for r in read]
        run(worker, f"{SCHEMA}.enqueue_event_job(uuid,text)", event, "m13")

        # A suspension, its end, a deletion and a restore: each its own UPDATE.
        lifecycle = f"{SCHEMA}.on_tenant_lifecycle(uuid)"
        for change in ("suspended", "reactivated", "deleted", "restored"):
            changed = run(maintenance, lifecycle, outbox.emit(tenant, f"tenancy.tenant.{change}"))
            assert changed[0][0] >= 1, change

    # The purge, with a row in every tenant table, the addresses gone by their trigger's cascade.
    gone = rows.tenant()
    plant_everything(su, rows, gone)
    su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, state, deleted_at, purge_after) "
        "VALUES (%s, 'purged', 'standard', 'deleted', now() - interval '31 days', "
        "now() - interval '1 day')",
        (gone,),
    )
    try:
        su.execute(
            "INSERT INTO m02_tenancy.purge_schedule (tenant_id, purge_after, claimed_at) "
            "VALUES (%s, now() - interval '1 day', now())",
            (gone,),
        )
        with connect("oaf_files_maintenance", autocommit=True) as files:
            run(files, f"{SCHEMA}.purge_tenant_rows(uuid)", gone)
    finally:
        su.execute("DELETE FROM m02_tenancy.purge_schedule WHERE tenant_id = %s", (gone,))
        su.execute("DELETE FROM m02_tenancy.tenants WHERE id = %s", (gone,))
    for table in (*READS[PURGE], "email_addresses"):
        left = su.execute(
            f"SELECT count(*) FROM {SCHEMA}.{table} WHERE tenant_id = %s", (gone,)
        ).fetchone()
        assert left == (0,), table

    owned = su.execute(
        "SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner "
        "WHERE r.rolname = ANY(%s) OR (r.rolname = %s AND p.pronamespace = %s::regnamespace)",
        ([DEFINER, READER, EVENT_JOBS], PURGE, SCHEMA),
    ).fetchall()
    assert ran == {r[0] for r in owned}


def plant_trigger(su: psycopg.Connection, tenant: uuid.UUID, kind: str) -> uuid.UUID:
    trigger = uuid.uuid4()
    su.execute(
        f"INSERT INTO {SCHEMA}.triggers (tenant_id, id, kind, target_kind, target_id, "
        "target_version, created_by_kind, created_by_id) VALUES (%s, %s, %s, 'diagnostic', "
        "'diagnostic', 1, 'user', 'usr_planted')",
        (tenant, trigger, kind),
    )
    return trigger
