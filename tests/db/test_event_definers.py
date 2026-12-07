# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's definers are out of the API login's reach (oaf-triggers#27; oaf-api#464).

A76 (``read_outbox``) and A77 (``enqueue_event_job``) are definers owned by roles that bypass the
wall, and neither filters by tenant: A76 hands over every tenant's event ids and types, A77 finds
any tenant's event by id. 0008 took A76 from ``oaf_app``; A77 was never granted to it. The rule
is wider than those two: **no security definer in schema ``m11_triggers`` is executable by
``oaf_app``.** The tenant-facing definers this module has (A14, A79, A80, A97, A100) live in
schema ``oaf`` and are pinned by ``test_definers``.

What each test proves:

* every security definer in ``m11_triggers`` is found from ``pg_proc``, with no name or owner
  filter, so a new one is found whatever it is called and whoever owns it;
* none of them is executable by ``oaf_app`` (``has_function_privilege``, so ``PUBLIC`` and role
  memberships count), and that rule sees a grant planted back, in a transaction rolled back after;
* every one of them is in ``DECLARED``, and the catalogue has no definer missing from it: an
  undeclared definer fails whatever its signature, before anyone has written a call for it;
* A76, A77 and anything ``oaf_app`` can execute, called by each of two tenants' sessions on
  ``oaf_app``, are refused (42501) by the missing grant, not by the body; A77 for the other
  tenant's event, the caller's own, and an id that does not exist alike, so the answer tells a
  tenant nothing about which ids exist;
* the event worker still reads both tenants' events, so the revoke took nothing from the one
  caller that needs them.
"""

import uuid

import psycopg
import pytest
from psycopg.types.json import Jsonb

from tests.dbfixtures import SCHEMA, Rows, connect, scoped

API_LOGIN = "oaf_app"

#: Every security definer in this module's schema: no name filter, no owner filter. With the
#: owner, and whether the API login may execute it.
SCHEMA_DEFINERS = """
SELECT p.oid::regprocedure::text, pg_get_userbyid(p.proowner),
       has_function_privilege(%(login)s, p.oid, 'EXECUTE')
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE p.prosecdef AND n.nspname = %(schema)s
 ORDER BY 1
"""

#: Every security definer in ``m11_triggers``, by signature, with its owner. A new one is added
#: here deliberately, with its grantees in ``test_definers``; one that arrives without a line here
#: fails ``test_every_schema_definer_is_declared``.
DECLARED: dict[str, str] = {
    f"{SCHEMA}.read_outbox(bigint,integer)": "m11_triggers_outbox_reader",  # A76
    f"{SCHEMA}.enqueue_event_job(uuid,text)": "m11_triggers_event_jobs",  # A77
    f"{SCHEMA}.purge_tenant_rows(uuid)": "oaf_purge",
    f"{SCHEMA}.on_tenant_lifecycle(uuid)": "m11_triggers_definer",  # A89
    f"{SCHEMA}.record_watcher_firing(uuid,text,jsonb)": "m11_triggers_definer",
}

#: The event definers (A76, A77): the two-tenant sweep calls these whatever the ACLs say.
EVENT_DEFINERS = {
    f"{SCHEMA}.read_outbox(bigint,integer)",
    f"{SCHEMA}.enqueue_event_job(uuid,text)",
}


def schema_definers(conn: psycopg.Connection) -> list[tuple[str, str, bool]]:
    found = conn.execute(SCHEMA_DEFINERS, {"login": API_LOGIN, "schema": SCHEMA}).fetchall()
    return [(sig, owner, bool(app)) for sig, owner, app in found]


def api_reach(conn: psycopg.Connection) -> list[str]:
    """The rule: every definer in the schema the API login may execute. Empty is the done state."""
    return [sig for sig, _, app in schema_definers(conn) if app]


def plant(su: psycopg.Connection, tenant: uuid.UUID) -> uuid.UUID:
    row = su.execute(
        f"INSERT INTO {SCHEMA}.outbox (tenant_id, trigger_id, type, payload) "
        "VALUES (%s, %s, 'trigger.watcher.stopped', %s) RETURNING id",
        (tenant, uuid.uuid4(), Jsonb({"reason": "planted"})),
    ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def xact_of(su: psycopg.Connection, event: uuid.UUID) -> int:
    row = su.execute(
        f"SELECT xact::text::bigint FROM {SCHEMA}.outbox WHERE id = %s", (event,)
    ).fetchone()
    assert row is not None
    return int(row[0])


def call(conn: psycopg.Connection, signature: str, event: uuid.UUID) -> None:
    """Call one definer with arguments of its own signature."""
    name, _, args = signature.partition("(")
    if args == "bigint,integer)":
        conn.execute(f"SELECT * FROM {name}(%s, %s)", (0, 1000))
    elif args == "uuid,text)":
        conn.execute(f"SELECT {name}(%s, %s)", (event, "m13"))
    else:  # a definer the API login can reach: the test must be taught how to call it
        pytest.fail(f"no call written for {signature}; add one here")


def test_no_schema_definer_is_executable_by_the_api_login(su: psycopg.Connection) -> None:
    found = schema_definers(su)
    assert EVENT_DEFINERS <= {sig for sig, *_ in found}, f"discovery found only {found}"
    assert api_reach(su) == []


def test_every_schema_definer_is_declared(su: psycopg.Connection) -> None:
    found = {sig: owner for sig, owner, _ in schema_definers(su)}
    undeclared = sorted(set(found) - set(DECLARED))
    assert not undeclared, f"undeclared security definers in {SCHEMA}: {undeclared}"
    assert found == DECLARED, "a declared definer is missing or has another owner"


def test_the_rule_sees_a_grant_planted_back(su: psycopg.Connection) -> None:
    """The plant is made as the definer's owner, the grantor 0004's grant had, and rolled back."""
    planted = f"{SCHEMA}.read_outbox(bigint,integer)"
    with pytest.raises(_RolledBack):
        with su.transaction():
            su.execute(f"GRANT EXECUTE ON FUNCTION {planted} TO {API_LOGIN}")
            assert api_reach(su) == [planted]
            raise _RolledBack
    assert api_reach(su) == []


class _RolledBack(Exception):
    """Raised to roll a planted grant back."""


@pytest.fixture
def two_tenants(su: psycopg.Connection, rows: Rows) -> list[tuple[uuid.UUID, str, uuid.UUID]]:
    """Two tenants, each with a live session credential and one event: (tenant, hash, event)."""
    found = []
    for _ in range(2):
        tenant = rows.tenant()
        found.append((tenant, rows.credential("session", tenant=tenant).hash, plant(su, tenant)))
    return found


@pytest.mark.parametrize("target", ["other_tenant", "own", "nonexistent"])
def test_a_tenant_session_is_refused_every_event_definer_and_anything_it_can_execute(
    su: psycopg.Connection,
    app: psycopg.Connection,
    two_tenants: list[tuple[uuid.UUID, str, uuid.UUID]],
    target: str,
) -> None:
    definers = sorted(EVENT_DEFINERS | set(api_reach(su)))
    for index, (tenant, credential, own_event) in enumerate(two_tenants):
        other_event = two_tenants[1 - index][2]
        event = {"other_tenant": other_event, "own": own_event, "nonexistent": uuid.uuid4()}[target]
        for signature in definers:
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as refused:
                with scoped(app, credential, tenant) as kind:
                    assert kind == "session"
                    call(app, signature, event)
            # Refused by the catalogue, not by the body's gate: the grant is gone.
            assert "permission denied for function" in str(refused.value), (signature, tenant)
    # No job was queued for either event by any of those calls.
    events = [event for *_, event in two_tenants]
    queued = su.execute("SELECT count(*) FROM oaf.jobs WHERE event_id = ANY(%s)", (events,))
    assert queued.fetchone() == (0,)


def test_the_event_worker_reads_both_tenants_events(
    su: psycopg.Connection, two_tenants: list[tuple[uuid.UUID, str, uuid.UUID]]
) -> None:
    events = [event for *_, event in two_tenants]
    floor = min(xact_of(su, event) for event in events) - 1
    with connect("oaf_worker", autocommit=True) as worker:
        read = worker.execute(
            f"SELECT event_id FROM {SCHEMA}.read_outbox(%s, %s)", (floor, 1000)
        ).fetchall()
    assert set(events) <= {row[0] for row in read}
