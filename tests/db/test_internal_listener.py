# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``TriggersInternalV1`` on the internal listener (oaf-triggers#30).

oaf-api's M6 calls ``set_triggers_enabled_for`` here after an agent's publish, stop or delete
commits, with its service token (``api`` in ``oaf.service_identities``) and the publisher's
credential forwarded in ``OAF-On-Behalf-Of``. These tests send exactly what the kernel's client
for the declaration sends, over the ASGI app, with real credential rows, so the caller is resolved
from the database. They build the headers by hand rather than binding a credential around the
kernel client: in one process the bound credential would also reach the server's own no-tenant
service-token lookup, which two processes never share.
"""

import secrets
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import psycopg
import pytest
from oaf_kernel.contracts.m11_triggers import TriggersInternalV1
from oaf_kernel.ids import from_uuid, new_id
from oaf_kernel.internal.contract import contract_id, operation_path

from oaf_triggers.app import create_internal_app
from oaf_triggers.settings import Settings
from tests.db.admin_support import Wiring, context, sha256, trigger_uuid
from tests.db.test_agent_triggers import agent, hook_for, stored
from tests.dbfixtures import Credential

_CONTRACT = contract_id(TriggersInternalV1)
PATH = operation_path(_CONTRACT.module, _CONTRACT.major, "set_triggers_enabled_for")


@pytest.fixture
def tokens(su: psycopg.Connection) -> Iterator[dict[str, str]]:
    made = {service: secrets.token_hex(32) for service in ("api", "orchestrator")}
    for service, token in made.items():
        su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (service, sha256(token)),
        )
    try:
        yield made
    finally:
        su.execute(
            "DELETE FROM oaf.service_identities WHERE token_hash = ANY(%s)",
            ([sha256(t) for t in made.values()],),
        )


@pytest.fixture
async def http(wiring: Wiring) -> AsyncIterator[httpx.AsyncClient]:
    app = create_internal_app(Settings(), engine=wiring.engine, service=wiring.service)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://triggers-internal") as c:
        yield c


def headers(token: str, credential: Credential) -> dict[str, str]:
    return {
        "Authorization": f"Service {token}",
        "OAF-On-Behalf-Of": f"{credential.hash};{from_uuid(credential.tenant, 'ten')}",
        "OAF-Source": "ui",
        "Idempotency-Key": new_id("idk"),
    }


def body(agent_id: str, version: int, enabled: bool) -> dict[str, Any]:
    return {"target": {"kind": "agent", "id": agent_id, "version": version}, "enabled": enabled}


async def test_publish_and_stop_reach_the_triggers_through_the_internal_listener(
    wiring: Wiring, http: httpx.AsyncClient, tokens: dict[str, str]
) -> None:
    tenant = wiring.rows.tenant()
    credential = wiring.rows.credential("session", tenant=tenant)
    ctx = context(credential)
    agt = new_id("agt")
    wiring.agents.live[(ctx.tenant_id, agt)] = 1
    hook, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 1)))

    # Publish 2: retargeted and on, checked under the publisher's own credential.
    wiring.agents.live[(ctx.tenant_id, agt)] = 2
    answer = await http.post(
        PATH, json=body(agt, 2, True), headers=headers(tokens["api"], credential)
    )
    assert answer.status_code == 200, answer.text
    assert answer.json() == {"on": 1}
    assert stored(wiring.su, trigger_uuid(hook.id))[2:4] == (2, True)
    assert wiring.agents.asked[-1] == credential.hash
    # The actor written into the change came from the database: the planted session's user.
    entry, _ = wiring.audit.entries[-1]
    assert entry.actor.kind == "user"

    # Stop 2: off.
    wiring.agents.stop(ctx.tenant_id, agt)
    answer = await http.post(
        PATH, json=body(agt, 2, False), headers=headers(tokens["api"], credential)
    )
    assert answer.json() == {"on": 0}
    assert stored(wiring.su, trigger_uuid(hook.id))[3] is False

    # A stale publish is the service's refusal, carried over the wire unchanged.
    answer = await http.post(
        PATH, json=body(agt, 2, True), headers=headers(tokens["api"], credential)
    )
    assert (answer.status_code, answer.json()["error"]["code"]) == (
        409,
        "trigger.target_not_published",
    )


async def test_only_oaf_api_may_call_and_only_with_a_publishing_credential(
    wiring: Wiring, http: httpx.AsyncClient, tokens: dict[str, str]
) -> None:
    tenant = wiring.rows.tenant()
    session = wiring.rows.credential("session", tenant=tenant)
    request = body(new_id("agt"), 1, False)
    # Another service's token: not a declared caller.
    answer = await http.post(PATH, json=request, headers=headers(tokens["orchestrator"], session))
    assert (answer.status_code, answer.json()["error"]["code"]) == (403, "auth.forbidden")
    # A job credential (a firing's): not a kind the operation admits.
    job = wiring.rows.credential("job", tenant=tenant)
    answer = await http.post(PATH, json=request, headers=headers(tokens["api"], job))
    assert answer.json()["error"]["code"] == "auth.credential_kind_not_accepted"
    # No idempotency key on a mutating call: refused before anything runs.
    no_key = headers(tokens["api"], session)
    del no_key["Idempotency-Key"]
    answer = await http.post(PATH, json=request, headers=no_key)
    assert answer.status_code == 400
    # The api with a session and a key: admitted.
    answer = await http.post(PATH, json=request, headers=headers(tokens["api"], session))
    assert (answer.status_code, answer.json()) == (200, {"on": 0})


async def test_a_delegated_stop_switches_the_triggers_off(
    wiring: Wiring, http: httpx.AsyncClient, tokens: dict[str, str]
) -> None:
    """Round 1 of oaf-triggers#31: every kind the declaration admits is resolved, ``delegation``
    included (an installed template's agent stopped or deleted by its publisher), so a delegated
    stop does not leave the agent's triggers on. Its actor is M01's: the ``publisher``."""
    tenant = wiring.rows.tenant()
    owner = context(wiring.rows.credential("session", tenant=tenant))
    agt = new_id("agt")
    wiring.agents.live[(owner.tenant_id, agt)] = 1
    hook, _ = await wiring.service.create_trigger(owner, hook_for(agent(agt, 1)))
    wiring.agents.stop(owner.tenant_id, agt)

    delegated = wiring.rows.credential("delegation", tenant=tenant)
    answer = await http.post(
        PATH, json=body(agt, 1, False), headers=headers(tokens["api"], delegated)
    )
    assert (answer.status_code, answer.json()) == (200, {"on": 0}), answer.text
    assert stored(wiring.su, trigger_uuid(hook.id))[3] is False
    entry, _ = wiring.audit.entries[-1]
    assert (entry.action, entry.actor.kind) == ("trigger.disabled", "publisher")


async def test_the_assistants_run_acts_as_the_user_it_acts_for(
    wiring: Wiring, http: httpx.AsyncClient, tokens: dict[str, str]
) -> None:
    """OpenAgenticFramework#627: the meta assistant publishes under its ``run`` credential on a
    person's behalf. M01 names that person as the actor (source table, R20), and M13 refuses an
    audit entry naming any other; this listener named the run, so ``trigger.created`` was never
    audited and the trigger was recorded as created by the run. The on-behalf-of user is read
    from the database (``oaf.current_run_on_behalf_of``), never from the call."""
    tenant = wiring.rows.tenant()
    owner = context(wiring.rows.credential("session", tenant=tenant))
    agt = new_id("agt")
    wiring.agents.live[(owner.tenant_id, agt)] = 1
    hook, _ = await wiring.service.create_trigger(owner, hook_for(agent(agt, 1)))
    wiring.agents.live[(owner.tenant_id, agt)] = 2

    run = wiring.rows.credential("run", tenant=tenant)
    row = wiring.su.execute(
        "SELECT subject_id FROM oaf.credentials WHERE hash = %s", (run.hash,)
    ).fetchone()
    assert row is not None
    person = new_id("usr")
    wiring.su.execute(
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
        "on_behalf_of_user_id) VALUES (%s, %s, 'assistant:planted:1', %s, %s)",
        (tenant, row[0], person, person),
    )
    try:
        answer = await http.post(PATH, json=body(agt, 2, True), headers=headers(tokens["api"], run))
        assert (answer.status_code, answer.json()) == (200, {"on": 1}), answer.text
        entry, _ = wiring.audit.entries[-1]
        assert (entry.actor.kind, entry.actor.id) == ("user", person)
        # A run acting for nobody is still the run.
        wiring.su.execute(
            "UPDATE m01_identity.run_scopes SET on_behalf_of_user_id = NULL "
            "WHERE tenant_id = %s AND run_id = %s",
            (tenant, row[0]),
        )
        wiring.agents.stop(owner.tenant_id, agt)
        answer = await http.post(
            PATH, json=body(agt, 2, False), headers=headers(tokens["api"], run)
        )
        assert answer.status_code == 200, answer.text
        entry, _ = wiring.audit.entries[-1]
        assert entry.actor.kind == "run"
    finally:
        wiring.su.execute(
            "DELETE FROM m01_identity.run_scopes WHERE tenant_id = %s AND run_id = %s",
            (tenant, row[0]),
        )
    assert hook.id
