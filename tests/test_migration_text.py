# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the migrations say, read from their text: no database needed.

oaf-api's guard pins each definer by a digest of its text, in one shape its generator can parse.
These tests hold the shape here, so a definer written another way fails in this repository rather
than as a red migrate step in oaf-api's.
"""

import importlib
import re

import pytest

V1 = importlib.import_module("oaf_triggers.migrations.versions.0001_triggers")
V2 = importlib.import_module("oaf_triggers.migrations.versions.0002_oaf_definers")
V3 = importlib.import_module("oaf_triggers.migrations.versions.0003_handler_firing_tenant")
V4 = importlib.import_module("oaf_triggers.migrations.versions.0004_watcher_alert_reader")
V6 = importlib.import_module("oaf_triggers.migrations.versions.0006_watchers")
V9 = importlib.import_module("oaf_triggers.migrations.versions.0009_bound_trigger_target")
V10 = importlib.import_module("oaf_triggers.migrations.versions.0010_bound_trigger_source_node")
V12 = importlib.import_module("oaf_triggers.migrations.versions.0012_connector_watchers")
V13 = importlib.import_module("oaf_triggers.migrations.versions.0013_run_now_stopped_trigger")

DEFINERS = {
    "oaf.resolve_webhook_endpoint": V2.RESOLVE,
    "oaf.enqueue_webhook_firing": V2.ENQUEUE,
    "oaf.firing_binding": V2.BINDING,
    "oaf.enqueue_trigger_run": V13.TEST_RUN,
    "oaf.firing_outcome": V2.OUTCOME,
    "m11_triggers.read_outbox": V4.READ_OUTBOX,
    "m11_triggers.purge_tenant_rows": V2.PURGE_TENANT_ROWS,
    "m11_triggers.enqueue_event_job": V4.ENQUEUE_EVENT_JOB,
    "oaf.enqueue_watcher_polls": V12.ENQUEUE_POLLS,
    "m11_triggers.record_watcher_firing": V6.RECORD_FIRING,
    "oaf.bound_trigger_target": V10.BOUND_TARGET,
}
# 0002's reader, replaced by 0004's; 0009's pin read, replaced by 0010's; and 0006's A16, replaced
# by 0012's; and 0002's A14, replaced by 0013's: still held to the shape, since the guard
# digests them too.
REPLACED = {
    "m11_triggers.read_outbox (0002)": V2.READ_OUTBOX,
    "oaf.bound_trigger_target (0009)": V9.BOUND_TARGET,
    "oaf.enqueue_watcher_polls (0006)": V6.ENQUEUE_POLLS,
    "oaf.enqueue_trigger_run (0002)": V2.TEST_RUN,
}

# RETURNS, LANGUAGE, volatility, SECURITY DEFINER, SET search_path, then a dollar-quoted body whose
# tag is letters and underscores only: the one shape oaf-api's generator reads.
SHAPE = re.compile(
    r"^CREATE FUNCTION (?P<name>[a-z0-9_]+\.[a-z0-9_]+)\((?P<args>[^)]*)\)\s*RETURNS .+?\n"
    r"LANGUAGE plpgsql (?P<vol>STABLE|VOLATILE) SECURITY DEFINER SET search_path = pg_catalog "
    r"AS \$(?P<tag>[a-z_]+)\$\n.*\n\$(?P=tag)\$$",
    re.DOTALL,
)


@pytest.mark.parametrize("name", sorted(DEFINERS))
def test_every_definer_is_in_the_shape_the_guard_reads(name: str) -> None:
    found = SHAPE.match(DEFINERS[name])
    assert found is not None, name
    assert found["name"] == name


@pytest.mark.parametrize("name", sorted(REPLACED))
def test_a_replaced_definer_is_in_the_shape_the_guard_reads(name: str) -> None:
    assert SHAPE.match(REPLACED[name]) is not None, name


def test_the_chain_is_four_revisions_in_order() -> None:
    assert (V1.revision, V1.down_revision) == ("0001_triggers", None)
    assert (V2.revision, V2.down_revision) == ("0002_oaf_definers", "0001_triggers")
    assert (V3.revision, V3.down_revision) == (
        "0003_handler_firing_tenant",
        "0002_oaf_definers",
    )
    assert (V4.revision, V4.down_revision) == (
        "0004_watcher_alert_reader",
        "0003_handler_firing_tenant",
    )


def test_0013_follows_0012_and_refuses_only_a_suspended_trigger() -> None:
    """#656: Run now starts a trigger a person stopped, never a suspended one."""
    assert (V13.revision, V13.down_revision) == (
        "0013_run_now_stopped_trigger",
        "0012_connector_watchers",
    )
    assert "IF trig.disabled_by_suspension THEN" in V13.TEST_RUN
    assert "trig.enabled" not in V13.TEST_RUN
    # Everything after the check is 0002's, unchanged.
    assert V13.TEST_RUN.split("END IF;")[-1] == V2.TEST_RUN.split("END IF;")[-1]
    assert V13.OWNED[-1] == "REVOKE m11_triggers_definer FROM oaf_owner"
    assert "GRANT EXECUTE ON FUNCTION oaf.enqueue_trigger_run(uuid, text) TO oaf_app" in V13.OWNED


def test_0006_follows_0005() -> None:
    assert (V6.revision, V6.down_revision) == ("0006_watchers", "0005_schedules_and_lifecycle")


def test_the_watcher_definers_answer_no_tenant() -> None:
    """A16 answers a count; the item firing answers its status, run id and the two limits."""
    assert "RETURNS TABLE (enqueued integer)" in V6.ENQUEUE_POLLS.split("LANGUAGE", 1)[0]
    head = V6.RECORD_FIRING.split("LANGUAGE", 1)[0]
    assert (
        "RETURNS TABLE (status text, run_id uuid, max_running integer, "
        "max_starts_per_minute integer)"
    ) in head
    # A16 writes its jobs through M1's A169 with no firing key and no secret.
    assert (
        "oaf.enqueue_firing_job_row(w.tenant_id, 'watcher_poll', w.trigger_id, NULL, NULL)"
        in V6.ENQUEUE_POLLS
    )


def test_0003_only_grants_the_binding_read_to_the_handler() -> None:
    """No body changes in 0003: the guard's digests of 0002 still hold."""
    assert V3.GRANTS == ("GRANT EXECUTE ON FUNCTION oaf.firing_binding(uuid) TO oaf_worker",)
    assert (
        V3.STATEMENTS[0] == "GRANT m11_triggers_definer TO oaf_owner WITH INHERIT FALSE, SET TRUE"
    )
    assert V3.STATEMENTS[-1] == "REVOKE m11_triggers_definer FROM oaf_owner"
    assert not any("CREATE" in s for s in V3.STATEMENTS)


def test_firing_outcome_returns_only_status_and_run_id() -> None:
    """A100 answers committed / not committed and the run id: never a tenant, never the input."""
    head = V2.OUTCOME.split("LANGUAGE", 1)[0]
    assert "RETURNS TABLE (committed boolean, run_id uuid)" in head


def test_firing_binding_returns_what_m1_reads() -> None:
    head = V2.BINDING.split("LANGUAGE", 1)[0]
    assert "RETURNS TABLE (tenant_id uuid, trigger_id uuid, this_transaction boolean)" in head


def test_resolve_returns_no_tenant_and_no_trigger() -> None:
    """The handler learns nothing about the tenant from the token."""
    head = V2.RESOLVE.split("LANGUAGE", 1)[0]
    assert "tenant" not in head and "trigger" not in head


def test_firing_outcome_revokes_before_it_asks() -> None:
    body = V2.OUTCOME
    assert body.index("oaf.revoke_firing_credentials") < body.index("run_committed(")


def test_a_reopen_asks_firing_outcome_before_it_mints() -> None:
    body = V2.ENQUEUE
    assert body.index("oaf.firing_outcome(existing.id)") < body.index("reopened_txid =")
    assert body.index("reopened_txid =") < body.index("oaf.mint_bound_job_credential")


def test_every_tenant_table_is_walled_against_a_file_link() -> None:
    for table, wall in V1.WALLED:
        assert V1.NO_FILE_LINK in wall, table
    assert V1.NO_FILE_LINK in V1.IDEMPOTENCY_WALL


def test_no_job_reaches_the_endpoints_or_the_schedules() -> None:
    walls = dict(V1.WALLED)
    for table in ("webhook_endpoints", "schedules", "triggers"):
        assert V1.NO_JOB in walls[table], table
    for table in ("trigger_firings", "watchers", "watcher_seen", "outbox"):
        assert V1.NO_JOB not in walls[table], table


def test_no_column_holds_a_secret_value() -> None:
    """Rule 5: a header key's hash or a signing secret's handle, never a value."""
    endpoints = next(t for t in V1.TABLES if "TABLE m11_triggers.webhook_endpoints" in t)
    assert "header_key_hash text CHECK (header_key_hash ~ '^[0-9a-f]{64}$')" in endpoints
    assert "secret_id text CHECK (secret_id ~ '^sec_[0-9a-f]{32}$')" in endpoints
    for table in V1.TABLES:
        assert not re.search(r"\b(secret|signing_key|header_key)\s+(text|bytea)", table)


def test_the_definer_owner_writes_only_firings_and_events() -> None:
    writes = [g for g in V1.DEFINER_GRANTS if re.search(r"\b(INSERT|UPDATE|DELETE)\b", g)]
    assert writes == [
        "GRANT SELECT, UPDATE (updated_at) ON m11_triggers.triggers TO m11_triggers_definer",
        "GRANT SELECT, INSERT, UPDATE ON m11_triggers.trigger_firings TO m11_triggers_definer",
        "GRANT INSERT (tenant_id, trigger_id, type, payload) ON m11_triggers.outbox "
        "TO m11_triggers_definer",
    ]


def test_the_reader_is_the_workers_and_names_the_watcher_from_the_row() -> None:
    """A76 (0004): the worker gate before any read, the same commit-safe shape as 0002, and the
    stopped watcher's id from the row's own ``trigger_id`` -- the payload is not named at all."""
    head, body = V4.READ_OUTBOX.split("LANGUAGE", 1)
    assert (
        "RETURNS TABLE (seq bigint, event_id uuid, event_type text, subject_id text, xact bigint)"
        in head
    )
    assert body.index("IF session_user <> 'oaf_worker' THEN") < body.index("FROM m11_triggers")
    assert "payload" not in body and "actor" not in body
    assert "o.xact < horizon" in body and "o.xact <= last_xact" in body
    folded = " ".join(body.split())
    assert (
        "CASE WHEN o.type = 'trigger.watcher.stopped' "
        "THEN 'trg_' || replace(o.trigger_id::text, '-', '') END"
    ) in folded


def test_the_event_job_takes_its_tenant_from_the_outbox_row() -> None:
    body = V4.ENQUEUE_EVENT_JOB
    gate = body.index("IF session_user <> 'oaf_worker' THEN")
    read = body.index("FROM m11_triggers.outbox o WHERE o.id = p_event")
    assert gate < read < body.index("oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event)")


def test_0004_grants_the_event_job_to_the_worker_alone() -> None:
    """The reader keeps 0002's two grantees (its body refuses ``oaf_app``); the new event-job
    definer is the worker's alone."""
    executes = [s for s in (*V4.READER_STATEMENTS, *V4.GRANTS) if s.startswith("GRANT EXECUTE")]
    assert executes == [
        "GRANT EXECUTE ON FUNCTION m11_triggers.read_outbox(bigint, integer) "
        "TO oaf_app, oaf_worker",
        "GRANT EXECUTE ON FUNCTION m11_triggers.enqueue_event_job(uuid, text) TO oaf_worker",
    ]
    assert "GRANT SELECT (id, tenant_id) ON m11_triggers.outbox TO m11_triggers_event_jobs" in (
        V4.GRANTS
    )


V5 = importlib.import_module("oaf_triggers.migrations.versions.0005_schedules_and_lifecycle")
V7 = importlib.import_module("oaf_triggers.migrations.versions.0007_triggers_logins")


def test_0007_replaces_a89_with_one_change_the_session_user() -> None:
    """oaf-triggers#24: A89 as 0005 wrote it but for the login it admits, in the guard's shape;
    the operator's ``oaf_maint`` is named nowhere in the new body."""
    replaced = V7.ON_TENANT_LIFECYCLE.replace("CREATE OR REPLACE FUNCTION", "CREATE FUNCTION", 1)
    found = SHAPE.match(replaced)
    assert found is not None and found["name"] == "m11_triggers.on_tenant_lifecycle"
    assert "IF session_user <> 'oaf_triggers_maintenance' THEN" in V7.ON_TENANT_LIFECYCLE
    assert "oaf_maint'" not in V7.ON_TENANT_LIFECYCLE

    def code(sql: str) -> list[str]:
        return [
            line
            for line in sql.replace("CREATE OR REPLACE FUNCTION", "CREATE FUNCTION").splitlines()
            if not line.strip().startswith("--") and "session_user" not in line
        ]

    assert code(V7.ON_TENANT_LIFECYCLE) == code(V5.ON_TENANT_LIFECYCLE)


def test_0007_moves_the_schedule_loop_off_the_shared_worker_login() -> None:
    """A81 to ``oaf_triggers_worker`` and away from ``oaf_worker``; nothing granted to
    ``oaf_maint``; the firing loop's table grants are 0001's for its own statements and no more."""
    statements = (*V7.TABLE_GRANTS, *V7.OWNED)
    assert "GRANT EXECUTE ON FUNCTION oaf.enqueue_due_schedules() TO oaf_triggers_worker" in (
        statements
    )
    assert "REVOKE EXECUTE ON FUNCTION oaf.enqueue_due_schedules() FROM oaf_worker" in statements
    for sig in (
        "oaf.enqueue_watcher_polls()",
        "m11_triggers.record_watcher_firing(uuid, text, jsonb)",
    ):
        assert f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_triggers_worker" in statements
        assert f"REVOKE EXECUTE ON FUNCTION {sig} FROM oaf_worker" in statements
    assert V7.down_revision == "0006_watchers"
    grants = [s for s in statements if s != V7.ON_TENANT_LIFECYCLE]
    assert not any(re.search(r"\boaf_maint\b", s) for s in grants)
    worker = [s for s in V7.TABLE_GRANTS if s.endswith("TO oaf_triggers_worker")]
    assert worker == [
        "GRANT SELECT ON m11_triggers.triggers TO oaf_triggers_worker",
        "GRANT SELECT, UPDATE (outcome, limit_hit, payload, updated_at) "
        "ON m11_triggers.trigger_firings TO oaf_triggers_worker",
        "GRANT INSERT (tenant_id, trigger_id, type, payload) ON m11_triggers.outbox "
        "TO oaf_triggers_worker",
        "GRANT SELECT, UPDATE (status, failures, next_poll_at, last_poll_at, last_error) "
        "ON m11_triggers.watchers TO oaf_triggers_worker",
        "GRANT SELECT, INSERT ON m11_triggers.watcher_seen TO oaf_triggers_worker",
    ]


V8 = importlib.import_module("oaf_triggers.migrations.versions.0008_outbox_api_reach")


def test_0008_takes_the_reader_from_the_api_login_and_changes_nothing_else() -> None:
    """oaf-triggers#27: one revoke, by the reader's owner (the grantor of 0004's grant), under the
    momentary grant; no definer body and no other grant."""
    assert (V8.revision, V8.down_revision) == ("0008_outbox_api_reach", "0007_triggers_logins")
    assert V8.STATEMENTS == (
        "GRANT m11_triggers_outbox_reader TO oaf_owner WITH INHERIT FALSE, SET TRUE",
        "SET ROLE m11_triggers_outbox_reader",
        "REVOKE EXECUTE ON FUNCTION m11_triggers.read_outbox(bigint, integer) FROM oaf_app",
        "RESET ROLE",
        "REVOKE m11_triggers_outbox_reader FROM oaf_owner",
    )


def test_0009_follows_0008_and_grants_the_pin_read_to_the_listener_login_alone() -> None:
    assert (V9.revision, V9.down_revision) == ("0009_bound_trigger_target", "0008_outbox_api_reach")
    grants = [s for s in V9.OWNED if s.startswith("GRANT EXECUTE")]
    assert grants == ["GRANT EXECUTE ON FUNCTION oaf.bound_trigger_target() TO oaf_app"]
    assert "REVOKE EXECUTE ON FUNCTION oaf.bound_trigger_target() FROM PUBLIC" in V9.OWNED


def test_the_pin_read_answers_the_pin_only_from_the_callers_binding() -> None:
    """oaf-kernel#216: no argument (the trigger is the binding's), the four pin columns and never
    a tenant, and the row held FOR SHARE so a change of pin waits for the start that read it."""
    head, body = V9.BOUND_TARGET.split("LANGUAGE", 1)
    assert head.startswith("CREATE FUNCTION oaf.bound_trigger_target()\n")
    assert (
        "RETURNS TABLE (trigger_id uuid, target_kind text, target_id text, target_version integer)"
        in head
    )
    assert "oaf.current_job_binding()" in body
    assert "t.tenant_id = caller_tenant" in body
    assert "FOR SHARE OF t" in body


def test_0010_follows_0009_and_recreates_the_pin_read_with_the_same_grant() -> None:
    """oaf-orchestrator#104: the result gains a column, so the function is dropped and created
    again in one migration, with 0009's revoke and its one grant to the listener login after it,
    and nothing else granted."""
    assert (V10.revision, V10.down_revision) == (
        "0010_bound_trigger_source_node",
        "0009_bound_trigger_target",
    )
    drop = V10.OWNED.index("DROP FUNCTION oaf.bound_trigger_target()")
    create = V10.OWNED.index(V10.BOUND_TARGET)
    revoke = V10.OWNED.index("REVOKE EXECUTE ON FUNCTION oaf.bound_trigger_target() FROM PUBLIC")
    grants = [s for s in V10.OWNED if s.startswith("GRANT EXECUTE")]
    assert grants == ["GRANT EXECUTE ON FUNCTION oaf.bound_trigger_target() TO oaf_app"]
    assert drop < create < revoke < V10.OWNED.index(grants[0])
    # Under the definer role, as 0009 created it, so the owner is unchanged.
    assert V10.OWNED.index("SET ROLE m11_triggers_definer") < drop
    assert V10.OWNED.index("RESET ROLE") > V10.OWNED.index(grants[0])


def test_0010_pin_read_answers_the_source_node_and_nothing_else_new() -> None:
    """The pin read answers the row's ``source_node_id`` beside 0009's four columns; the body is
    0009's but for that column, so the binding-only key, the tenant wall and FOR SHARE stand."""
    head, body = V10.BOUND_TARGET.split("LANGUAGE", 1)
    assert " ".join(head.split()) == (
        "CREATE FUNCTION oaf.bound_trigger_target() RETURNS TABLE (trigger_id uuid, target_kind "
        "text, target_id text, target_version integer, source_node_id text)"
    )
    old_body = V9.BOUND_TARGET.split("LANGUAGE", 1)[1]
    assert body.replace(", t.source_node_id", "").replace(" or node", "") == old_body
