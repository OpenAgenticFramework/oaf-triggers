# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``/v1/triggers`` routes through the gateway's door (contract M11 section 3, P2-G5).

Requests carry what ``oaf-api``'s gateway sends: its own service token (``Service <token>``,
registered in ``oaf.service_identities`` as ``api``) and the caller's credential hash and tenant
in ``OAF-On-Behalf-Of``. The caller is resolved from the database, so these tests plant real
credential rows and never a context.
"""

import secrets
import uuid
from collections.abc import AsyncIterator, Iterator

import httpx
import psycopg
import pytest
from oaf_kernel.ids import from_uuid

from oaf_triggers.app import create_app
from oaf_triggers.settings import Settings
from tests.db.admin_support import Wiring, sha256, trigger_uuid
from tests.dbfixtures import Credential

WEBHOOK = {
    "target": {"kind": "diagnostic", "id": "diagnostic", "version": 1},
    "webhook": {"auth_mode": "header_key"},
}


@pytest.fixture
def tokens(su: psycopg.Connection) -> Iterator[dict[str, str]]:
    made: dict[str, str] = {}
    for service in ("api", "orchestrator"):
        made[service] = secrets.token_hex(32)
        su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (service, sha256(made[service])),
        )
    try:
        yield made
    finally:
        su.execute(
            "DELETE FROM oaf.service_identities WHERE token_hash = ANY(%s)",
            ([sha256(t) for t in made.values()],),
        )


@pytest.fixture
async def client(wiring: Wiring) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(Settings(), engine=wiring.engine, service=wiring.service)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://triggers") as http:
        yield http


def gateway(token: str, credential: Credential, source: str = "ui") -> dict[str, str]:
    return {
        "Authorization": f"Service {token}",
        "OAF-On-Behalf-Of": f"{credential.hash};{from_uuid(credential.tenant, 'ten')}",
        "OAF-Source": source,
    }


async def test_create_shows_the_secret_once_and_get_never(
    wiring: Wiring,
    client: httpx.AsyncClient,
    tokens: dict[str, str],
) -> None:
    tenant = wiring.rows.tenant()
    owner = gateway(tokens["api"], wiring.rows.credential("session", tenant=tenant))
    created = await client.post("/v1/triggers", json=WEBHOOK, headers=owner)
    assert created.status_code == 201, created.text
    body = created.json()
    secret = body["secret"]
    trigger_id = body["trigger"]["id"]
    assert body["trigger"]["url"].startswith("https://api.planted.invalid/v1/hooks/")
    for path in (f"/v1/triggers/{trigger_id}", "/v1/triggers", f"/v1/triggers/{trigger_id}"):
        shown = await client.get(path, headers=owner)
        assert shown.status_code == 200
        assert secret not in shown.text and "secret" not in shown.text
    rotated = await client.post(f"/v1/triggers/{trigger_id}/rotate-secret", headers=owner)
    assert rotated.status_code == 200
    assert set(rotated.json()) == {"secret"} and rotated.json()["secret"] != secret
    # The actor came from the database: the user the planted session names.
    assert wiring.su.execute(
        "SELECT created_by_kind FROM m11_triggers.triggers WHERE id = %s",
        (trigger_uuid(trigger_id),),
    ).fetchone() == ("user",)


async def test_another_tenant_through_the_gateway_gets_not_found(
    wiring: Wiring,
    client: httpx.AsyncClient,
    tokens: dict[str, str],
) -> None:
    owner = gateway(tokens["api"], wiring.rows.credential("session", tenant=wiring.rows.tenant()))
    stranger = gateway(
        tokens["api"], wiring.rows.credential("session", tenant=wiring.rows.tenant())
    )
    trigger_id = (await client.post("/v1/triggers", json=WEBHOOK, headers=owner)).json()["trigger"][
        "id"
    ]
    for method, path in (
        ("GET", f"/v1/triggers/{trigger_id}"),
        ("PATCH", f"/v1/triggers/{trigger_id}"),
        ("DELETE", f"/v1/triggers/{trigger_id}"),
        ("POST", f"/v1/triggers/{trigger_id}/enable"),
        ("POST", f"/v1/triggers/{trigger_id}/disable"),
        ("POST", f"/v1/triggers/{trigger_id}/rotate-secret"),
        ("POST", f"/v1/triggers/{trigger_id}/test"),
        ("GET", f"/v1/triggers/{trigger_id}/firings"),
    ):
        kw = {"json": {}} if method in ("PATCH", "POST") else {}
        answer = await client.request(method, path, headers=stranger, **kw)
        assert answer.status_code == 404, (method, path, answer.text)
        assert answer.json()["error"]["code"] == "trigger.not_found"
    listed = await client.get("/v1/triggers", headers=stranger)
    assert listed.json()["items"] == []
    still = await client.get(f"/v1/triggers/{trigger_id}", headers=owner)
    assert still.status_code == 200 and still.json()["enabled"] is True


async def test_a_file_link_credential_is_refused_at_the_door(
    wiring: Wiring,
    client: httpx.AsyncClient,
    tokens: dict[str, str],
) -> None:
    tenant = wiring.rows.tenant()
    owner = gateway(tokens["api"], wiring.rows.credential("session", tenant=tenant))
    trigger_id = (await client.post("/v1/triggers", json=WEBHOOK, headers=owner)).json()["trigger"][
        "id"
    ]
    link = gateway(tokens["api"], wiring.rows.credential("file_link", tenant=tenant), "file_link")
    for method, path in (
        ("GET", "/v1/triggers"),
        ("GET", f"/v1/triggers/{trigger_id}"),
        ("POST", "/v1/triggers"),
        ("DELETE", f"/v1/triggers/{trigger_id}"),
        ("POST", f"/v1/triggers/{trigger_id}/test"),
    ):
        kw = {"json": WEBHOOK if path == "/v1/triggers" else {}} if method == "POST" else {}
        answer = await client.request(method, path, headers=link, **kw)
        assert answer.status_code == 403, (method, path, answer.text)
        assert answer.json()["error"]["code"] == "auth.credential_kind_not_accepted"
    assert wiring.identity.calls == [
        call for call in wiring.identity.calls if call[0] == from_uuid(tenant, "ten")
    ]
    assert (await client.get(f"/v1/triggers/{trigger_id}", headers=owner)).status_code == 200
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.triggers WHERE tenant_id = %s", (tenant,)
    ).fetchone() == (1,)


async def test_only_the_gateway_may_call_and_only_for_somebody(
    wiring: Wiring,
    client: httpx.AsyncClient,
    tokens: dict[str, str],
) -> None:
    credential = wiring.rows.credential("session", tenant=wiring.rows.tenant())
    other_service = await client.get(
        "/v1/triggers", headers=gateway(tokens["orchestrator"], credential)
    )
    assert other_service.status_code == 403
    nobody = {"Authorization": f"Service {tokens['api']}", "OAF-Source": "ui"}
    assert (await client.get("/v1/triggers", headers=nobody)).status_code == 401
    forged = Credential("x", sha256("never issued"), credential.tenant, "session")
    assert (
        await client.get("/v1/triggers", headers=gateway(tokens["api"], forged))
    ).status_code == 401
    unknown = gateway(secrets.token_hex(32), credential)
    assert (await client.get("/v1/triggers", headers=unknown)).status_code == 401
    assert wiring.identity.calls == []


async def test_test_route_answers_202_with_the_run_id(
    wiring: Wiring,
    client: httpx.AsyncClient,
    tokens: dict[str, str],
) -> None:
    owner = gateway(tokens["api"], wiring.rows.credential("session", tenant=wiring.rows.tenant()))
    trigger_id = (await client.post("/v1/triggers", json=WEBHOOK, headers=owner)).json()["trigger"][
        "id"
    ]
    answer = await client.post(
        f"/v1/triggers/{trigger_id}/test", json={"input": {"n": 1}}, headers=owner
    )
    assert answer.status_code == 202, answer.text
    (start,) = wiring.orchestrator.starts
    assert answer.json() == {"run_id": start.run_id} and start.credential_live
    firings = await client.get(f"/v1/triggers/{trigger_id}/firings", headers=owner)
    assert [f["outcome"] for f in firings.json()["items"]] == ["started"]


async def test_limits_outside_their_range_answer_limit_out_of_range(
    wiring: Wiring,
    client: httpx.AsyncClient,
    tokens: dict[str, str],
) -> None:
    owner = gateway(tokens["api"], wiring.rows.credential("session", tenant=wiring.rows.tenant()))
    for limits in ({"max_running": 0}, {"max_running": 1001}, {"max_starts_per_minute": 6001}):
        answer = await client.post("/v1/triggers", json={**WEBHOOK, **limits}, headers=owner)
        assert answer.status_code == 400, answer.text
        assert answer.json()["error"]["code"] == "trigger.limit_out_of_range"
    trigger_id = (await client.post("/v1/triggers", json=WEBHOOK, headers=owner)).json()["trigger"][
        "id"
    ]
    patched = await client.patch(
        f"/v1/triggers/{trigger_id}", json={"max_starts_per_minute": 0}, headers=owner
    )
    assert patched.status_code == 400
    assert patched.json()["error"]["code"] == "trigger.limit_out_of_range"
    assert uuid.UUID(hex=trigger_id[4:])  # a boundary id
