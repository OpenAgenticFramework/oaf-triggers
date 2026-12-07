# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's definers against the real database, each called as the login the contract names.

The webhook handler's three steps run as ``oaf_worker`` with **no credential in scope**: that is
the point of them (M11 section 2). The test button runs as ``oaf_app`` under the caller's own
credential. The superuser plants rows and reads the answer.
"""

import threading
import uuid

import psycopg
import pytest

from tests.dbfixtures import SCHEMA, Planted, Rows, commit_run, connect, scoped

ENQUEUE = "SELECT * FROM oaf.enqueue_webhook_firing(%s, %s, %s::jsonb)"
COLUMNS = (
    "status",
    "firing_id",
    "run_id",
    "trigger_id",
    "credential",
    "max_running",
    "retry_after_s",
)


def enqueue(
    worker: psycopg.Connection, hook: Planted, key: str | None, payload: str = '{"a": 1}'
) -> dict[str, object]:
    row = worker.execute(ENQUEUE, (hook.endpoint, key, payload)).fetchone()
    assert row is not None
    return dict(zip(COLUMNS, row, strict=True))


def abandon(worker: psycopg.Connection, firing_id: object) -> None:
    """The handler's outcome lookup for a start that never committed (the stand-in A101 says no)."""
    found = worker.execute("SELECT committed FROM oaf.firing_outcome(%s)", (firing_id,)).fetchall()
    assert found == [(False,)]


def firing(su: psycopg.Connection, firing_id: object) -> dict[str, object]:
    cur = su.execute(
        f"SELECT outcome, limit_hit, payload, run_id, reopened_txid IS NOT NULL, "
        f"credential_expires_at IS NOT NULL FROM {SCHEMA}.trigger_firings WHERE id = %s",
        (firing_id,),
    )
    row = cur.fetchone()
    assert row is not None
    names = ("outcome", "limit_hit", "payload", "run_id", "reopened", "has_expiry")
    return dict(zip(names, row, strict=True))


# --- A79 ------------------------------------------------------------------------------------


def test_resolve_answers_a_live_endpoint_with_no_tenant(
    worker: psycopg.Connection, rows: Rows
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    cur = worker.execute("SELECT * FROM oaf.resolve_webhook_endpoint(%s)", (hook.token,))
    assert [d.name for d in cur.description or ()] == [
        "endpoint_id",
        "auth_mode",
        "header_key_hash",
        "secret_id",
        "response_mode",
        "timeout_s",
    ]
    found = cur.fetchall()
    assert len(found) == 1
    assert found[0][0] == hook.endpoint and found[0][1] == "header_key"


@pytest.mark.parametrize("case", ["unknown", "disabled", "suspended", "tenant", "no_secret"])
def test_unknown_disabled_suspended_and_secretless_resolve_to_nothing(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection, case: str
) -> None:
    tenant = rows.tenant()
    live = rows.webhook(tenant)
    hook = rows.webhook(
        tenant,
        enabled=case not in ("disabled", "suspended"),
        suspended=case == "suspended",
        keyed=case != "no_secret",
    )
    if case == "tenant":
        su.execute(
            "UPDATE oaf.tenant_links SET state = 'suspended' WHERE tenant_id = %s", (tenant,)
        )
    token = "A" * 43 if case == "unknown" else hook.token
    found = worker.execute("SELECT * FROM oaf.resolve_webhook_endpoint(%s)", (token,)).fetchall()
    assert found == []
    # The control: the same tenant's live hook still resolves, unless the tenant is the case.
    control = worker.execute(
        "SELECT count(*) FROM oaf.resolve_webhook_endpoint(%s)", (live.token,)
    ).fetchone()
    assert control == ((0,) if case == "tenant" else (1,))


# --- A80 ------------------------------------------------------------------------------------


def test_a_new_firing_gets_a_preallocated_run_and_one_bound_credential(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant, max_running=7)
    got = enqueue(worker, hook, "delivery-1")
    assert got["status"] == "start"
    assert got["trigger_id"] == hook.trigger and got["max_running"] == 7
    assert isinstance(got["credential"], str) and got["credential"].startswith("oafj_ten_")
    firing_id = got["firing_id"]
    run_id = got["run_id"]
    assert isinstance(firing_id, uuid.UUID) and firing_id.version == 4
    assert isinstance(run_id, uuid.UUID) and run_id.version == 7
    row = firing(su, firing_id)
    assert row["outcome"] == "pending" and row["payload"] == {"a": 1}
    assert row["has_expiry"] and not row["reopened"]
    creds = rows.firing_credentials(firing_id)
    assert [live for _, _, live in creds] == [True]
    scope = su.execute(
        "SELECT tenant_id, bound_scope, expires_at <= now() + interval '10 minutes' "
        "FROM oaf.credentials WHERE hash = %s",
        (creds[0][0],),
    ).fetchone()
    # oaf-api#421: the scope names the firing's key as M9 sees it, so M9 refuses any other key.
    assert scope == (
        tenant,
        {"trigger_id": str(hook.trigger), "firing_key": "delivery:delivery-1"},
        True,
    )


def test_a_keyless_delivery_is_its_own_firing(worker: psycopg.Connection, rows: Rows) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    one = enqueue(worker, hook, None)
    two = enqueue(worker, hook, None)
    assert (one["status"], two["status"]) == ("start", "start")
    assert one["run_id"] != two["run_id"]


def test_webhook_per_minute_limit_counted_by_definer_without_credential(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant, max_starts_per_minute=3)
    started = [enqueue(worker, hook, f"k{i}")["status"] for i in range(3)]
    over = enqueue(worker, hook, "k3")
    assert started == ["start"] * 3
    assert over["status"] == "limited" and over["credential"] is None
    assert isinstance(over["retry_after_s"], int) and 1 <= over["retry_after_s"] <= 60
    assert firing(su, over["firing_id"])["limit_hit"] == "max_starts_per_minute"
    assert rows.firing_credentials(over["firing_id"]) == []  # type: ignore[arg-type]
    event = su.execute(
        f"SELECT payload->>'limit' FROM {SCHEMA}.outbox WHERE trigger_id = %s "
        "AND type = 'trigger.trigger.limited'",
        (hook.trigger,),
    ).fetchall()
    assert event == [("max_starts_per_minute",)]


def test_concurrent_deliveries_never_overrun_the_per_minute_limit(rows: Rows) -> None:
    """20 deliveries at once against a limit of 5: exactly 5 start, the rest are limited."""
    tenant = rows.tenant()
    hook = rows.webhook(tenant, max_starts_per_minute=5)
    results: list[str] = []
    lock = threading.Lock()
    barrier = threading.Barrier(20)

    def deliver(i: int) -> None:
        with connect("oaf_worker", autocommit=True) as conn:
            barrier.wait()
            status = enqueue(conn, hook, f"flood-{i}")["status"]
        with lock:
            results.append(str(status))

    threads = [threading.Thread(target=deliver, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert sorted(results) == sorted(["start"] * 5 + ["limited"] * 15)


def test_keyed_retry_while_first_request_pending_mints_nothing(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    first = enqueue(worker, hook, "same")
    again = enqueue(worker, hook, "same")
    assert again["status"] == "in_progress"
    assert again["credential"] is None and again["run_id"] == first["run_id"]
    assert isinstance(again["retry_after_s"], int) and again["retry_after_s"] >= 1
    assert [live for _, _, live in rows.firing_credentials(first["firing_id"])] == [True]  # type: ignore[arg-type]
    assert firing(su, first["firing_id"])["outcome"] == "pending"


def test_keyed_retry_of_committed_firing_answers_started_without_minting(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    first = enqueue(worker, hook, "done")
    su.execute(
        f"UPDATE {SCHEMA}.trigger_firings SET outcome = 'started', payload = NULL WHERE id = %s",
        (first["firing_id"],),
    )
    again = enqueue(worker, hook, "done")
    assert (again["status"], again["run_id"], again["credential"]) == (
        "started",
        first["run_id"],
        None,
    )
    assert len(rows.firing_credentials(first["firing_id"])) == 1  # type: ignore[arg-type]


def test_keyed_retry_after_abandon_reopens_once_and_revokes_the_earlier_credential(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection, run_committed: str
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    first = enqueue(worker, hook, "retry")
    looked = worker.execute(
        "SELECT * FROM oaf.firing_outcome(%s)", (first["firing_id"],)
    ).fetchall()
    assert looked == [(False, first["run_id"])]
    assert firing(su, first["firing_id"])["outcome"] == "abandoned"

    again = enqueue(worker, hook, "retry")
    assert again["status"] == "start"
    assert again["firing_id"] == first["firing_id"] and again["run_id"] == first["run_id"]
    assert again["credential"] not in (None, first["credential"])
    row = firing(su, first["firing_id"])
    assert row["outcome"] == "pending" and row["reopened"]
    creds = rows.firing_credentials(first["firing_id"])  # type: ignore[arg-type]
    assert [(revoked, live) for _, revoked, live in creds] == [(True, False), (False, True)]


def test_keyed_retry_of_a_dead_pending_firing_whose_run_committed_answers_started(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection, run_committed: str
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    first = enqueue(worker, hook, "expired")
    su.execute(
        f"UPDATE {SCHEMA}.trigger_firings SET credential_expires_at = now() - interval '1 second' "
        "WHERE id = %s",
        (first["firing_id"],),
    )
    commit_run(su, first["run_id"])  # type: ignore[arg-type]
    again = enqueue(worker, hook, "expired")
    assert (again["status"], again["run_id"], again["credential"]) == (
        "started",
        first["run_id"],
        None,
    )
    assert firing(su, first["firing_id"])["outcome"] == "started"
    creds = rows.firing_credentials(first["firing_id"])  # type: ignore[arg-type]
    assert [(revoked, live) for _, revoked, live in creds] == [(True, False)]


def test_a_live_pending_row_is_never_reopened(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection, run_committed: str
) -> None:
    """The negative control of the reopen: only abandoned and dead-credential rows reopen."""
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    first = enqueue(worker, hook, "live")
    for _ in range(3):
        assert enqueue(worker, hook, "live")["status"] == "in_progress"
    assert not firing(su, first["firing_id"])["reopened"]
    assert len(rows.firing_credentials(first["firing_id"])) == 1  # type: ignore[arg-type]


def test_enqueue_refuses_an_endpoint_that_stopped_being_live(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    su.execute(f"UPDATE {SCHEMA}.triggers SET enabled = false WHERE id = %s", (hook.trigger,))
    assert enqueue(worker, hook, "late")["status"] == "not_found"
    count = su.execute(
        f"SELECT count(*) FROM {SCHEMA}.trigger_firings WHERE trigger_id = %s", (hook.trigger,)
    ).fetchone()
    assert count == (0,)


# --- A100 and A97 ---------------------------------------------------------------------------


def test_firing_outcome_revokes_every_credential_and_records_started(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection, run_committed: str
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    first = enqueue(worker, hook, "outcome")
    commit_run(su, first["run_id"])  # type: ignore[arg-type]
    cur = worker.execute("SELECT * FROM oaf.firing_outcome(%s)", (first["firing_id"],))
    assert [d.name for d in cur.description or ()] == ["committed", "run_id"]
    assert cur.fetchall() == [(True, first["run_id"])]
    row = firing(su, first["firing_id"])
    assert row["outcome"] == "started" and row["payload"] is None
    creds = rows.firing_credentials(first["firing_id"])  # type: ignore[arg-type]
    assert [revoked for _, revoked, _ in creds] == [True]


def test_firing_outcome_of_an_unknown_firing_answers_nothing(
    worker: psycopg.Connection, run_committed: str
) -> None:
    assert worker.execute("SELECT * FROM oaf.firing_outcome(%s)", (uuid.uuid4(),)).fetchall() == []


def test_a_credential_is_minted_only_in_the_transaction_that_bound_the_row(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection
) -> None:
    """A95 refuses a firing row this transaction did not insert or reopen (via A97)."""
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    first = enqueue(worker, hook, "bound")
    binding = su.execute("SELECT * FROM oaf.firing_binding(%s)", (first["firing_id"],)).fetchall()
    assert binding == [(tenant, hook.trigger, False, "delivery:bound")]
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        su.execute(
            "SELECT oaf.mint_bound_job_credential('webhook_firing', %s)", (first["firing_id"],)
        )


def test_the_handler_login_cannot_mint_directly(worker: psycopg.Connection, rows: Rows) -> None:
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        worker.execute("SELECT oaf.mint_bound_job_credential('webhook_firing', gen_random_uuid())")
    # 0003: it may read the binding, which names the firing's tenant, trigger and key (0005) and
    # nothing else, and which A95 alone acts on (this_transaction is false outside A80's own
    # transaction).
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    first = enqueue(worker, hook, "read")
    found = worker.execute("SELECT * FROM oaf.firing_binding(%s)", (first["firing_id"],))
    assert [d.name for d in found.description or ()] == [
        "tenant_id",
        "trigger_id",
        "this_transaction",
        "firing_key",
    ]
    assert found.fetchall() == [(tenant, hook.trigger, False, "delivery:read")]


# --- A14 ------------------------------------------------------------------------------------


def test_test_button_starts_through_a_firing_of_the_callers_own_tenant(
    app: psycopg.Connection, rows: Rows, su: psycopg.Connection
) -> None:
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    session = rows.credential("session", tenant=tenant)
    with scoped(app, session.hash, tenant):
        found = app.execute(
            "SELECT * FROM oaf.enqueue_trigger_run(%s, 'button1')", (hook.trigger,)
        ).fetchall()
    assert len(found) == 1
    firing_id, run_id, credential = found[0]
    assert run_id.version == 7 and credential.startswith("oafj_ten_")
    key = su.execute(
        f"SELECT source, firing_key, outcome FROM {SCHEMA}.trigger_firings WHERE id = %s",
        (firing_id,),
    ).fetchone()
    assert key == ("test", "button1", "pending")


@pytest.mark.parametrize("case", ["other_tenant", "suspended", "job"])
def test_test_button_refuses_another_tenant_a_suspended_trigger_and_a_job(
    app: psycopg.Connection, rows: Rows, case: str
) -> None:
    tenant = rows.tenant()
    if case == "suspended":
        hook = rows.webhook(tenant, enabled=False, suspended=True)
    else:
        hook = rows.webhook(tenant)
    caller_tenant = rows.tenant() if case == "other_tenant" else tenant
    caller = rows.credential("job" if case == "job" else "session", tenant=caller_tenant)
    expected = {"other_tenant": "trigger.not_found", "suspended": "trigger.disabled", "job": ""}
    with pytest.raises(psycopg.Error) as raised:
        with scoped(app, caller.hash, caller_tenant):
            app.execute("SELECT * FROM oaf.enqueue_trigger_run(%s, 'b')", (hook.trigger,))
    if case == "job":
        assert isinstance(raised.value, psycopg.errors.InsufficientPrivilege)
    else:
        assert expected[case] in str(raised.value)


def test_test_button_starts_a_trigger_a_person_stopped(app: psycopg.Connection, rows: Rows) -> None:
    """OpenAgenticFramework#656 (0013): Run now is a person's manual start, so a trigger a person
    turned off still runs once; only the suspension's refuses (above)."""
    tenant = rows.tenant()
    hook = rows.webhook(tenant, enabled=False)
    session = rows.credential("session", tenant=tenant)
    with scoped(app, session.hash, tenant):
        found = app.execute(
            "SELECT * FROM oaf.enqueue_trigger_run(%s, 'b')", (hook.trigger,)
        ).fetchall()
    assert len(found) == 1


# --- grants, owners and the purge -----------------------------------------------------------

OWNED = {
    "oaf.resolve_webhook_endpoint(text)": ("m11_triggers_definer", {"oaf_worker"}),
    "oaf.enqueue_webhook_firing(uuid,text,jsonb)": ("m11_triggers_definer", {"oaf_worker"}),
    "oaf.firing_outcome(uuid)": ("m11_triggers_definer", {"oaf_worker"}),
    # 0003: the handler reads its firing's tenant here (it mints nothing through it).
    "oaf.firing_binding(uuid)": ("m11_triggers_definer", {"oaf_minting", "oaf_worker"}),
    "oaf.enqueue_trigger_run(uuid,text)": ("m11_triggers_definer", {"oaf_app"}),
    # 0005 (oaf-triggers#2): the schedule loop's no-credential step, and the lifecycle consumer's;
    # 0007 (oaf-triggers#24) moves the first to the loop's own login and grants the second to the
    # consumer's (``oaf_maint`` keeps its grant, which A89's body refuses).
    "oaf.enqueue_due_schedules()": ("m11_triggers_definer", {"oaf_triggers_worker"}),
    "m11_triggers.on_tenant_lifecycle(uuid)": (
        "m11_triggers_definer",
        {"oaf_maint", "oaf_triggers_maintenance"},
    ),
    # 0004 gave 0002's grants again (its body refuses every login but oaf_worker); 0008
    # (oaf-triggers#27) takes the API login's away.
    "m11_triggers.read_outbox(bigint,integer)": ("m11_triggers_outbox_reader", {"oaf_worker"}),
    "m11_triggers.enqueue_event_job(uuid,text)": ("m11_triggers_event_jobs", {"oaf_worker"}),
    "m11_triggers.purge_tenant_rows(uuid)": ("oaf_purge", {"oaf_maint", "oaf_files_maintenance"}),
    # 0006: the watcher loop's poll jobs (no credential) and item firings (the poll job's); 0007
    # (oaf-triggers#24) moves both to the loop's own login.
    "oaf.enqueue_watcher_polls()": ("m11_triggers_definer", {"oaf_triggers_worker"}),
    "m11_triggers.record_watcher_firing(uuid,text,jsonb)": (
        "m11_triggers_definer",
        {"oaf_triggers_worker"},
    ),
    # 0009 (oaf-kernel#216): the bound trigger's pin, for M9's triggered start on its listener.
    "oaf.bound_trigger_target()": ("m11_triggers_definer", {"oaf_app"}),
    # 0011 (oaf-triggers#6): the SMTP listener's RCPT and DATA steps, with no credential.
    "oaf.resolve_email_address(text,text)": ("m11_triggers_definer", {"oaf_triggers_worker"}),
    "oaf.enqueue_email_intake(text,text,text,bytea)": (
        "m11_triggers_definer",
        {"oaf_triggers_worker"},
    ),
}


@pytest.mark.parametrize("signature", sorted(OWNED))
def test_each_definer_has_its_owner_and_exactly_its_grantees(
    su: psycopg.Connection, signature: str
) -> None:
    owner, grantees = OWNED[signature]
    row = su.execute(
        "SELECT pg_get_userbyid(p.proowner), p.prosecdef, p.proconfig, "
        "ARRAY(SELECT DISTINCT a.grantee::regrole::text FROM aclexplode(p.proacl) a "
        "WHERE a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner) "
        "FROM pg_proc p WHERE p.oid = %s::regprocedure",
        (signature,),
    ).fetchone()
    assert row is not None
    assert row[0] == owner and row[1] is True and row[2] == ["search_path=pg_catalog"]
    assert set(row[3]) == grantees


def test_the_definer_owner_bypasses_the_wall_and_logs_in_nowhere(su: psycopg.Connection) -> None:
    row = su.execute(
        "SELECT rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname = 'm11_triggers_definer'"
    ).fetchone()
    assert row == (True, False)


def test_purge_is_refused_unless_the_purge_is_claimed(rows: Rows) -> None:
    tenant = rows.tenant()
    with connect("oaf_files_maintenance", autocommit=True) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as raised:
            conn.execute("SELECT m11_triggers.purge_tenant_rows(%s)", (tenant,))
    assert "the purge is not claimed" in str(raised.value)


def test_a_trigger_turned_off_by_suspension_can_never_be_enabled(
    su: psycopg.Connection, rows: Rows
) -> None:
    """Why A79 needs no second look at ``disabled_by_suspension``: the row cannot be both.

    The "suspended" case above plants a trigger the suspension turned off, which is therefore
    disabled; this is the schema half that makes that the only shape such a row can take.
    """
    tenant = rows.tenant()
    hook = rows.webhook(tenant, enabled=False, suspended=True)
    with pytest.raises(psycopg.errors.CheckViolation):
        su.execute(f"UPDATE {SCHEMA}.triggers SET enabled = true WHERE id = %s", (hook.trigger,))


def test_purge_removes_every_row_of_a_claimed_tenant_and_no_other(
    su: psycopg.Connection, rows: Rows
) -> None:
    """Driven through M2's real claim check (``oaf.tenant_purge_claimed``), planted as oaf-api's
    own purge tests plant it: a deleted tenant past its grace with a claimed schedule row."""
    from tests.db.test_walls import plant_everything

    gone, kept = rows.tenant(), rows.tenant()
    plant_everything(su, rows, gone)
    plant_everything(su, rows, kept)
    tables = ("triggers", "webhook_endpoints", "schedules", "watchers", "watcher_seen")
    tables += ("trigger_firings", "outbox")

    def count(tenant: uuid.UUID) -> dict[str, int]:
        found = {}
        for table in tables:
            row = su.execute(
                f"SELECT count(*) FROM {SCHEMA}.{table} WHERE tenant_id = %s", (tenant,)
            ).fetchone()
            assert row is not None
            found[table] = row[0]
        return found

    su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, state, deleted_at, purge_after) "
        "VALUES (%s, 'purged', 'standard', 'deleted', now() - interval '31 days', "
        "now() - interval '1 day')",
        (gone,),
    )
    su.execute(
        "INSERT INTO m02_tenancy.purge_schedule (tenant_id, purge_after, claimed_at) "
        "VALUES (%s, now() - interval '1 day', now())",
        (gone,),
    )
    try:
        assert count(gone) == dict.fromkeys(tables, 1)
        with connect("oaf_files_maintenance", autocommit=True) as conn:
            conn.execute("SELECT m11_triggers.purge_tenant_rows(%s)", (gone,))
        assert count(gone) == dict.fromkeys(tables, 0)
        assert count(kept) == dict.fromkeys(tables, 1)
    finally:
        su.execute("DELETE FROM m02_tenancy.purge_schedule WHERE tenant_id = %s", (gone,))
        su.execute("DELETE FROM m02_tenancy.tenants WHERE id = %s", (gone,))


def test_abandoned_firings_keep_their_per_minute_slot(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection, run_committed: str
) -> None:
    """Failed starts cannot beat the limit: an abandoned firing still counts for its minute.

    Three deliveries are admitted and every start fails (firing_outcome finds no committed run,
    the row goes ``abandoned``); a fourth with a new key is limited all the same.
    """
    tenant = rows.tenant()
    hook = rows.webhook(tenant, max_starts_per_minute=3)
    for i in range(3):
        got = enqueue(worker, hook, f"failed-{i}")
        assert got["status"] == "start"
        abandon(worker, got["firing_id"])
        assert firing(su, got["firing_id"])["outcome"] == "abandoned"
    assert enqueue(worker, hook, "fourth")["status"] == "limited"


def test_a_retry_after_an_abandon_is_refused_once_the_limit_is_reached(
    worker: psycopg.Connection, rows: Rows, run_committed: str
) -> None:
    """A keyed retry is an admission of its own: start, abandon and retry under one key spends a
    slot each time, and the retry that would pass the limit is refused (it can come back next
    minute). The firing keeps its run id and no credential is minted for the refused retry."""
    tenant = rows.tenant()
    hook = rows.webhook(tenant, max_starts_per_minute=2)
    first = enqueue(worker, hook, "a")
    abandon(worker, first["firing_id"])
    again = enqueue(worker, hook, "a")
    assert (again["status"], again["run_id"]) == ("start", first["run_id"])
    abandon(worker, first["firing_id"])
    refused = enqueue(worker, hook, "a")
    assert (refused["status"], refused["credential"]) == ("limited", None)
    assert refused["run_id"] == first["run_id"]
    assert len(rows.firing_credentials(first["firing_id"])) == 2  # type: ignore[arg-type]
    # And with another key's start in the window, the first retry is already refused.
    other = rows.webhook(tenant, max_starts_per_minute=2)
    one = enqueue(worker, other, "x")
    enqueue(worker, other, "y")
    abandon(worker, one["firing_id"])
    assert enqueue(worker, other, "x")["status"] == "limited"


def test_limited_calls_do_not_keep_the_trigger_shut(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection
) -> None:
    """The one exclusion from the count: rows this limit itself turned away. Aged out of the
    window, the admitted firings free their slots even though the limited ones are newer."""
    tenant = rows.tenant()
    hook = rows.webhook(tenant, max_starts_per_minute=1)
    assert enqueue(worker, hook, "one")["status"] == "start"
    for i in range(5):
        assert enqueue(worker, hook, f"over-{i}")["status"] == "limited"
    su.execute(
        f"UPDATE {SCHEMA}.trigger_firings SET fired_at = now() - interval '2 minutes' "
        "WHERE trigger_id = %s AND limit_hit IS NULL",
        (hook.trigger,),
    )
    assert enqueue(worker, hook, "after")["status"] == "start"


def test_a_delivery_key_cannot_name_a_test_button_firing(
    worker: psycopg.Connection, app: psycopg.Connection, rows: Rows, su: psycopg.Connection
) -> None:
    """Each source is its own key space: the same text as a test key and as a delivery key (in
    either spelling) makes separate firings with separate runs."""
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    session = rows.credential("session", tenant=tenant)
    with scoped(app, session.hash, tenant):
        test_run = app.execute(
            "SELECT run_id FROM oaf.enqueue_trigger_run(%s, 'button1')", (hook.trigger,)
        ).fetchone()
    assert test_run is not None
    plain = enqueue(worker, hook, "button1")
    prefixed = enqueue(worker, hook, "test:button1")
    assert (plain["status"], prefixed["status"]) == ("start", "start")
    assert len({test_run[0], plain["run_id"], prefixed["run_id"]}) == 3
    sources = su.execute(
        f"SELECT source, firing_key FROM {SCHEMA}.trigger_firings WHERE trigger_id = %s "
        "ORDER BY source, firing_key",
        (hook.trigger,),
    ).fetchall()
    assert sources == [("delivery", "button1"), ("delivery", "test:button1"), ("test", "button1")]


def test_an_abandoned_firing_keeps_no_payload(
    worker: psycopg.Connection, rows: Rows, su: psycopg.Connection, run_committed: str
) -> None:
    """Contract M11 section 1: the input is kept until the run has started. A firing whose start
    did not commit holds none either; its keyed retry brings the input again."""
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    got = enqueue(worker, hook, "p", '{"secret_looking": "x"}')
    assert firing(su, got["firing_id"])["payload"] == {"secret_looking": "x"}
    abandon(worker, got["firing_id"])
    assert firing(su, got["firing_id"])["payload"] is None
    enqueue(worker, hook, "p", '{"again": 1}')
    assert firing(su, got["firing_id"])["payload"] == {"again": 1}
