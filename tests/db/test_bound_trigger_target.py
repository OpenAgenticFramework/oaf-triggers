# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf.bound_trigger_target()`` against the real database (0009, oaf-kernel#216; 0010's
``source_node_id``, oaf-orchestrator#104).

M9 calls it as ``oaf_app`` under a firing's bound ``job`` credential, inside its triggered start's
transaction. What each test proves:

* it answers the bound trigger's own pin, and only that trigger's: a job bound to trigger A never
  reads B's pin, whatever else the tenant holds;
* nothing answers for a credential that is not a live firing binding, or for a binding whose
  trigger is in another tenant;
* the row is held ``FOR SHARE`` to commit: a retarget waits for the start that read the pin;
* it is owned by M11's definer owner and executable by ``oaf_app`` alone;
* it answers the bound row's ``source_node_id``, null for a trigger that names no node.
"""

import hashlib
import secrets
import uuid
from typing import Any

import psycopg
import pytest
from psycopg.types.json import Jsonb

from tests.dbfixtures import SCHEMA, Rows, connect, scoped

READ = "SELECT trigger_id, target_kind, target_id, target_version FROM oaf.bound_trigger_target()"
PIN_A = ("agent", "agt_" + "a" * 32, 3)
PIN_B = ("workflow", "wf_" + "b" * 32, 7)


def pin(su: psycopg.Connection, trigger: uuid.UUID, target: tuple[str, str, int]) -> None:
    su.execute(
        f"UPDATE {SCHEMA}.triggers SET target_kind = %s, target_id = %s, target_version = %s "
        "WHERE id = %s",
        (*target, trigger),
    )


def bound_job(
    rows: Rows,
    tenant: uuid.UUID,
    scope: dict[str, Any] | None,
    *,
    kind: str | None = "webhook_firing",
    expires: str = "10 minutes",
    revoked: bool = False,
) -> str:
    """A ``job`` credential as M1 mints a firing's: bound source kind, a source row id and the
    scope ``{trigger_id, firing_key}``. Returns its hash."""
    hashed = hashlib.sha256(secrets.token_hex(32).encode()).hexdigest()
    rows.su.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at, revoked, "
        "bound_source_kind, bound_source_id, bound_scope) "
        "VALUES (%s, %s, 'job', now() + %s::interval, %s, %s, %s, %s)",
        (
            hashed,
            tenant,
            expires,
            revoked,
            kind,
            None if kind is None else uuid.uuid4(),
            None if scope is None else Jsonb(scope),
        ),
    )
    rows.hashes.append(hashed)
    return hashed


def scope_of(trigger: uuid.UUID) -> dict[str, str]:
    return {"trigger_id": str(trigger), "firing_key": "delivery:k1"}


def read(app: psycopg.Connection, hashed: str, tenant: uuid.UUID) -> list[tuple[Any, ...]]:
    with scoped(app, hashed, tenant):
        return [tuple(r) for r in app.execute(READ).fetchall()]


def test_a_job_bound_to_trigger_a_reads_as_pin_and_never_bs(
    su: psycopg.Connection, rows: Rows, app: psycopg.Connection
) -> None:
    tenant = rows.tenant()
    a = rows.webhook(tenant).trigger
    b = rows.webhook(tenant).trigger
    pin(su, a, PIN_A)
    pin(su, b, PIN_B)
    job_a = bound_job(rows, tenant, scope_of(a))
    assert read(app, job_a, tenant) == [(a, *PIN_A)]
    # B's own job reads B's pin: the answer follows the binding, not anything the caller sends.
    job_b = bound_job(rows, tenant, scope_of(b))
    assert read(app, job_b, tenant) == [(b, *PIN_B)]


@pytest.mark.parametrize(
    "case",
    ["plain_job", "not_a_firing", "revoked", "expired", "no_trigger_in_scope", "session"],
)
def test_nothing_answers_for_a_credential_that_is_not_a_live_firing_binding(
    su: psycopg.Connection, rows: Rows, app: psycopg.Connection, case: str
) -> None:
    tenant = rows.tenant()
    trigger = rows.webhook(tenant).trigger
    pin(su, trigger, PIN_A)
    if case == "session":
        hashed = rows.credential("session", tenant=tenant).hash
    elif case == "plain_job":
        hashed = bound_job(rows, tenant, None, kind=None)
    elif case == "not_a_firing":
        hashed = bound_job(rows, tenant, scope_of(trigger), kind="oauth_flow")
    elif case == "revoked":
        hashed = bound_job(rows, tenant, scope_of(trigger), revoked=True)
    elif case == "expired":
        hashed = bound_job(rows, tenant, scope_of(trigger), expires="-1 minute")
    else:
        hashed = bound_job(rows, tenant, {"firing_key": "delivery:k1"})
    try:
        found = read(app, hashed, tenant)
    except psycopg.errors.Error:
        # A dead credential may be refused by M1's scope before the definer runs: also nothing.
        found = []
    assert found == [], case


def test_a_binding_naming_another_tenants_trigger_reads_nothing(
    su: psycopg.Connection, rows: Rows, app: psycopg.Connection
) -> None:
    mine, theirs = rows.tenant(), rows.tenant()
    their_trigger = rows.webhook(theirs).trigger
    pin(su, their_trigger, PIN_B)
    hashed = bound_job(rows, mine, scope_of(their_trigger))
    assert read(app, hashed, mine) == []


def test_a_retarget_waits_for_the_start_that_read_the_pin(
    su: psycopg.Connection, rows: Rows, app: psycopg.Connection
) -> None:
    """The row is held FOR SHARE until the reading transaction ends: a change of pin cannot pass a
    start in flight, and goes through once it commits."""
    tenant = rows.tenant()
    trigger = rows.webhook(tenant).trigger
    pin(su, trigger, PIN_A)
    hashed = bound_job(rows, tenant, scope_of(trigger))
    with scoped(app, hashed, tenant):
        assert app.execute(READ).fetchall() == [(trigger, *PIN_A)]
        with pytest.raises(psycopg.errors.LockNotAvailable), su.transaction():
            su.execute("SET LOCAL lock_timeout = '300ms'")
            pin(su, trigger, PIN_B)
    pin(su, trigger, PIN_B)
    assert read(app, hashed, tenant) == [(trigger, *PIN_B)]


def test_the_pin_read_is_m11s_and_the_listener_logins_alone(su: psycopg.Connection) -> None:
    row = su.execute(
        "SELECT pg_get_userbyid(p.proowner), p.prosecdef, p.proconfig, p.provolatile, "
        "ARRAY(SELECT DISTINCT a.grantee::regrole::text FROM aclexplode(p.proacl) a "
        "WHERE a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner) "
        "FROM pg_proc p WHERE p.oid = 'oaf.bound_trigger_target()'::regprocedure"
    ).fetchone()
    assert row is not None
    assert row[:4] == ("m11_triggers_definer", True, ["search_path=pg_catalog"], "v")
    assert set(row[4]) == {"oaf_app"}
    # And the run worker's login, for one, cannot call it.
    with connect("oaf_worker", autocommit=True) as worker:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            worker.execute(READ)


def test_bound_trigger_target_answers_the_source_node(
    su: psycopg.Connection, rows: Rows, app: psycopg.Connection
) -> None:
    """oaf-orchestrator#104: the row's ``source_node_id`` beside its pin, from the calling
    credential's own binding: a job bound to the webhook node's trigger reads that node, never the
    same workflow's schedule node, and a trigger that names no node reads null."""
    tenant = rows.tenant()
    hook, nightly, plain = (rows.webhook(tenant).trigger for _ in range(3))
    for trigger in (hook, nightly, plain):
        pin(su, trigger, PIN_B)
    su.execute(f"UPDATE {SCHEMA}.triggers SET source_node_id = 'hook' WHERE id = %s", (hook,))
    su.execute(f"UPDATE {SCHEMA}.triggers SET source_node_id = 'nightly' WHERE id = %s", (nightly,))
    with_node = f"{READ.split(' FROM ')[0]}, source_node_id FROM oaf.bound_trigger_target()"

    def read_node(hashed: str) -> list[tuple[Any, ...]]:
        with scoped(app, hashed, tenant):
            return [tuple(r) for r in app.execute(with_node).fetchall()]

    assert read_node(bound_job(rows, tenant, scope_of(hook))) == [(hook, *PIN_B, "hook")]
    assert read_node(bound_job(rows, tenant, scope_of(nightly))) == [(nightly, *PIN_B, "nightly")]
    assert read_node(bound_job(rows, tenant, scope_of(plain))) == [(plain, *PIN_B, None)]
