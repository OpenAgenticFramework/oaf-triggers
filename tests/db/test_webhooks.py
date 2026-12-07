# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``receiveWebhook`` end to end over HTTP, against the migrated database (contract M11 section 2).

Calls go through the public listener as the gateway forwards them (P2-G5): no platform credential,
only what a sender sends. M9 is the stand-in of ``admin_support`` that checks, at each start, that
the credential it was handed is a live ``job`` credential bound to a firing of that trigger; M3 is
``Signing`` below, which holds the signing secrets by handle and answers only yes or no (R24).
"""

import asyncio
import hashlib
import hmac
import json
import logging
import secrets
import time
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx
import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import VerifyWebhookSignature, WebhookSignatureVerdict
from oaf_kernel.contracts.m09_orchestrator import (
    TriggeredRunRef,
    TriggerLimits,
    TriggerResponse,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid

from oaf_triggers.app import create_app
from oaf_triggers.clients import SigningClient, UndeclaredSigning
from oaf_triggers.ports import WebhookSigning
from oaf_triggers.settings import Settings
from oaf_triggers.webhooks.handler import WebhookHandler
from tests.db.admin_support import (
    AGENT_PIN,
    Orchestrator,
    StoredSecret,
    Wiring,
    plant_node,
    repin,
)
from tests.dbfixtures import Planted

NOW = 1_800_000_000.0


class Signing:
    """M3's ``verify_webhook_signature``: the secret by handle, bound to one endpoint, yes or no."""

    def __init__(self, wiring: Wiring) -> None:
        self.vault = wiring.vault
        self.calls: list[tuple[str, str]] = []

    async def verify_webhook_signature(
        self,
        secret_id: str,
        endpoint_id: str,
        algorithm: Literal["hmac-sha256"],
        message: bytes,
        signature: bytes,
    ) -> bool:
        self.calls.append((secret_id, endpoint_id))
        stored = self.vault.secrets.get(secret_id)
        if stored is None or stored.purpose != "webhook_signing" or stored.bound_ref != endpoint_id:
            raise ApiError("vault.secret_not_found", status=404)
        expected = hmac.new(stored.value.encode(), message, hashlib.sha256).digest()
        return hmac.compare_digest(expected, signature)


@dataclass
class Hooks:
    wiring: Wiring
    client: httpx.AsyncClient
    signing: Signing
    orchestrator: Orchestrator
    handler: WebhookHandler
    clock: list[float] = field(default_factory=lambda: [NOW])

    def firings(self, hook: Planted) -> list[dict[str, Any]]:
        cur = self.wiring.su.execute(
            "SELECT id, firing_key, run_id, outcome, limit_hit, payload FROM "
            "m11_triggers.trigger_firings WHERE trigger_id = %s ORDER BY created_at",
            (hook.trigger,),
        )
        names = [d.name for d in cur.description or ()]
        return [dict(zip(names, r, strict=True)) for r in cur.fetchall()]

    def live_credentials(self, hook: Planted) -> int:
        found = self.wiring.su.execute(
            "SELECT count(*) FROM oaf.credentials c JOIN m11_triggers.trigger_firings f "
            "ON f.id = c.bound_source_id WHERE f.trigger_id = %s AND c.kind = 'job' "
            "AND NOT c.revoked AND c.expires_at > now()",
            (hook.trigger,),
        ).fetchone()
        assert found is not None
        return int(found[0])

    def events(self, hook: Planted, type_: str) -> list[dict[str, Any]]:
        found = self.wiring.su.execute(
            "SELECT payload FROM m11_triggers.outbox WHERE trigger_id = %s AND type = %s",
            (hook.trigger, type_),
        ).fetchall()
        return [r[0] for r in found]

    def signing_hook(self, tenant: uuid.UUID, **kwargs: Any) -> tuple[Planted, str]:
        endpoint = uuid.uuid4()
        handle = new_id("sec")
        value = secrets.token_urlsafe(32)
        self.wiring.vault.secrets[handle] = StoredSecret(
            from_uuid(tenant, "ten"), "hook", "webhook_signing", str(endpoint), value
        )
        hook = self.wiring.rows.webhook(tenant, endpoint=endpoint, secret_id=handle, **kwargs)
        return hook, value


def signed(
    secret: str, body: bytes, *, stamp: float = NOW, key: str | None = None
) -> dict[str, str]:
    ts = str(int(stamp))
    message = b"v1:" + ts.encode() + b":" + (key or "").encode() + b":" + body
    mac = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    headers = {"OAF-Webhook-Timestamp": ts, "OAF-Webhook-Signature": f"v1={mac}"}
    if key is not None:
        headers["Idempotency-Key"] = key
    return headers


def keyed(hook: Planted, key: str | None = None) -> dict[str, str]:
    headers = {"OAF-Webhook-Key": hook.header_key}
    if key is not None:
        headers["Idempotency-Key"] = key
    return headers


def build(
    wiring: Wiring, orchestrator: Any, signing: WebhookSigning, clock: Callable[[], float]
) -> tuple[WebhookHandler, httpx.AsyncClient]:
    handler = WebhookHandler(
        engine=wiring.engine, worker_engine=wiring.worker, orchestrator=orchestrator
    )
    app = create_app(
        Settings(),
        engine=wiring.engine,
        service=wiring.service,
        hooks=handler,
        signing=signing,
        clock=clock,
    )
    transport = httpx.ASGITransport(app=app)
    return handler, httpx.AsyncClient(transport=transport, base_url="http://triggers")


@pytest.fixture
async def hooks(wiring: Wiring, run_committed: str) -> AsyncIterator[Hooks]:
    signing = Signing(wiring)
    clock = [NOW]
    handler, client = build(wiring, wiring.orchestrator, signing, lambda: clock[0])
    async with client:
        yield Hooks(wiring, client, signing, wiring.orchestrator, handler, clock)


async def post(hooks: Hooks, hook: Planted | str, body: bytes, headers: dict[str, str]) -> Any:
    token = hook if isinstance(hook, str) else hook.token
    return await hooks.client.post(f"/v1/hooks/{token}", content=body, headers=headers)


# --- the started path ----------------------------------------------------------------------


async def test_a_keyed_call_starts_the_run_under_the_firings_own_credential(hooks: Hooks) -> None:
    tenant = hooks.wiring.rows.tenant()
    hook = hooks.wiring.rows.webhook(tenant)
    answer = await post(hooks, hook, b'{"order": 7}', keyed(hook))
    assert answer.status_code == 202, answer.text
    [firing] = hooks.firings(hook)
    run_id = from_uuid(firing["run_id"], "run")
    assert answer.json() == {"run_id": run_id, "status_url": f"/v1/runs/{run_id}"}
    [start] = hooks.orchestrator.starts
    assert start.credential_live and start.ctx.credential == "job"
    assert start.ctx.tenant_id == from_uuid(tenant, "ten")
    assert (start.run_id, start.input) == (run_id, {"order": 7})
    assert start.firing_key == f"delivery:{firing['firing_key']}"
    assert start.limits == TriggerLimits(max_running=10, max_starts_per_minute=60)
    # Recorded before the answer, the input cleared, and no credential of the firing left alive.
    assert (firing["outcome"], firing["payload"]) == ("started", None)
    assert hooks.live_credentials(hook) == 0
    [fired] = hooks.events(hook, "trigger.trigger.fired")
    assert fired["run_id"] == run_id and "order" not in json.dumps(fired)


async def test_a_delivery_starts_the_target_the_trigger_pins(hooks: Hooks) -> None:
    """oaf-kernel#216: the start names the trigger row's pin, and nothing else."""
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    repin(hooks.wiring.su, hook.trigger, AGENT_PIN)
    answer = await post(hooks, hook, b"{}", keyed(hook))
    assert answer.status_code == 202, answer.text
    [start] = hooks.orchestrator.starts
    assert start.target == AGENT_PIN


async def test_a_delivery_starts_at_the_trigger_rows_node(hooks: Hooks) -> None:
    """oaf-orchestrator#104: the start names the row's ``source_node_id``, which the stand-in M9
    (like the real one) refuses unless it is the row's; a trigger with no node sends none."""
    tenant = hooks.wiring.rows.tenant()
    hook = hooks.wiring.rows.webhook(tenant)
    plant_node(hooks.wiring.su, hook.trigger, "hook")
    plain = hooks.wiring.rows.webhook(tenant)
    for planted in (hook, plain):
        answer = await post(hooks, planted, b"{}", keyed(planted))
        assert answer.status_code == 202, answer.text
    assert [s.source_node_id for s in hooks.orchestrator.starts] == ["hook", None]


async def test_unknown_disabled_suspended_deleted_and_secretless_all_answer_one_404(
    hooks: Hooks,
) -> None:
    rows = hooks.wiring.rows
    live = rows.webhook(rows.tenant())
    disabled = rows.webhook(rows.tenant(), enabled=False)
    suspended_tenant = rows.webhook(rows.tenant(state="suspended"))
    off_by_suspension = rows.webhook(rows.tenant(), enabled=False, suspended=True)
    secretless = rows.webhook(rows.tenant(), keyed=False)
    deleted = rows.webhook(rows.tenant())
    hooks.wiring.su.execute("DELETE FROM m11_triggers.triggers WHERE id = %s", (deleted.trigger,))

    answers = []
    for hook in (disabled, suspended_tenant, off_by_suspension, secretless, deleted):
        answers.append(await post(hooks, hook, b"{}", keyed(hook)))
    # Another tenant's live key on an unknown token, and tokens A79 would refuse unread.
    for token in (secrets.token_urlsafe(32), "short", "x" * 129, "%2e%2e" + "a" * 43):
        answers.append(await post(hooks, token, b"{}", keyed(live)))
    shapes = set()
    for answer in answers:
        body = answer.json()
        body["error"].pop("request_id", None)
        headers = sorted(k for k in answer.headers if k.lower() != "x-request-id")
        shapes.add((answer.status_code, json.dumps(body, sort_keys=True), tuple(headers)))
    assert len(shapes) == 1, shapes
    [(status, body, _)] = shapes
    assert status == 404 and json.loads(body)["error"]["code"] == "webhook.address_not_found"
    assert hooks.orchestrator.starts == []
    for hook in (disabled, suspended_tenant, off_by_suspension, secretless):
        assert hooks.firings(hook) == []


# --- authentication before the body --------------------------------------------------------


async def test_an_unsigned_2_mib_body_answers_401_not_413(hooks: Hooks) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    huge = b"{" + b" " * (2 * 1024 * 1024) + b"}"
    for headers in ({}, {"OAF-Webhook-Key": "wrong"}):
        answer = await post(hooks, hook, huge, headers)
        assert answer.status_code == 401, answer.text
        assert answer.json()["error"]["code"] == "webhook.unauthenticated"
    assert hooks.firings(hook) == [] and hooks.orchestrator.starts == []


async def test_a_wrong_or_missing_key_is_401_whatever_the_body(hooks: Hooks) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    for headers in (
        {},
        {"OAF-Webhook-Key": ""},
        {"OAF-Webhook-Key": hook.header_key + "x"},
        {"OAF-Webhook-Key": hashlib.sha256(hook.header_key.encode()).hexdigest()},
        {"X-Api-Key": hook.header_key},
    ):
        answer = await post(hooks, hook, b"not json at all", headers)
        assert answer.status_code == 401, headers
    assert hooks.firings(hook) == []


async def test_a_body_over_one_mib_with_a_good_key_is_413_and_fires_nothing(
    hooks: Hooks,
) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    body = b'"' + b"a" * (1024 * 1024) + b'"'
    answer = await post(hooks, hook, body, keyed(hook))
    assert (
        answer.status_code == 413 and answer.json()["error"]["code"] == "webhook.payload_too_large"
    )
    exactly = b'"' + b"a" * (1024 * 1024 - 2) + b'"'
    assert (await post(hooks, hook, exactly, keyed(hook))).status_code == 202
    assert len(hooks.firings(hook)) == 1


async def test_a_body_that_is_not_json_is_refused_after_authentication(hooks: Hooks) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    answer = await post(hooks, hook, b"\xff\xfenot json", keyed(hook))
    assert answer.status_code == 422 and answer.json()["error"]["code"] == "request.validation"
    listed = await post(hooks, hook, b"[1, 2]", keyed(hook))
    assert listed.status_code == 202
    assert hooks.orchestrator.starts[-1].input == {"body": [1, 2]}


# --- tenants and other credentials ---------------------------------------------------------


async def test_another_tenants_key_never_opens_this_endpoint(hooks: Hooks) -> None:
    # 401, not 404: contract M11 section 5 (``webhook.unauthenticated``, 401, "missing or wrong")
    # and section 7 (``test_unsigned_or_wrong_key_webhook_refused_401``).
    rows = hooks.wiring.rows
    tenant_a, tenant_b = rows.tenant(), rows.tenant()
    hook_a, hook_b = rows.webhook(tenant_a), rows.webhook(tenant_b)
    assert (await post(hooks, hook_b, b"{}", keyed(hook_a))).status_code == 401
    assert hooks.firings(hook_b) == [] and hooks.firings(hook_a) == []
    # Tenant A's credential planted in every header the platform reads elsewhere changes nothing:
    # the run of B's hook starts in B, under B's firing credential.
    session_a = rows.credential("session", tenant=tenant_a)
    planted = {
        **keyed(hook_b),
        "Authorization": f"Bearer {session_a.value}",
        "OAF-On-Behalf-Of": f"{session_a.hash};{from_uuid(tenant_a, 'ten')}",
        "OAF-Tenant": from_uuid(tenant_a, "ten"),
    }
    answer = await post(hooks, hook_b, b"{}", planted)
    assert answer.status_code == 202, answer.text
    [start] = hooks.orchestrator.starts
    assert start.ctx.tenant_id == from_uuid(tenant_b, "ten") and start.credential_live
    assert start.ctx.credential_hash.get_secret_value() != session_a.hash
    assert start.trigger_id == from_uuid(hook_b.trigger, "trg")


async def test_a_file_link_credential_opens_nothing_and_never_starts_a_run(
    hooks: Hooks,
) -> None:
    rows = hooks.wiring.rows
    tenant = rows.tenant()
    hook = rows.webhook(tenant)
    link = rows.credential("file_link", tenant=tenant)
    as_link = {
        "Authorization": f"Bearer {link.value}",
        "OAF-On-Behalf-Of": f"{link.hash};{from_uuid(tenant, 'ten')}",
    }
    refused = await post(hooks, hook, b"{}", as_link)
    assert refused.status_code == 401 and hooks.firings(hook) == []
    accepted = await post(hooks, hook, b"{}", {**as_link, **keyed(hook)})
    assert accepted.status_code == 202
    [start] = hooks.orchestrator.starts
    assert start.ctx.credential == "job" and start.credential_live
    assert start.ctx.credential_hash.get_secret_value() != link.hash


# --- replays -------------------------------------------------------------------------------


async def test_a_replayed_delivery_key_starts_the_run_once(hooks: Hooks) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    first = await post(hooks, hook, b'{"n": 1}', keyed(hook, "dlv-42"))
    again = await post(hooks, hook, b'{"n": 2}', keyed(hook, "dlv-42"))
    assert first.status_code == again.status_code == 202
    assert first.json() == again.json()
    assert len(hooks.orchestrator.starts) == 1 and len(hooks.firings(hook)) == 1
    other = await post(hooks, hook, b"{}", keyed(hook, "dlv-43"))
    assert other.json()["run_id"] != first.json()["run_id"]


async def test_a_signed_call_without_a_delivery_key_is_refused_and_its_replay_starts_nothing(
    hooks: Hooks,
) -> None:
    hook, secret = hooks.signing_hook(hooks.wiring.rows.tenant())
    body = b'{"a": 1}'
    captured = signed(secret, body)  # validly signed, no Idempotency-Key
    for _ in range(3):
        answer = await post(hooks, hook, body, captured)
        assert answer.status_code == 400
        assert answer.json()["error"]["code"] == "request.validation"
    assert hooks.firings(hook) == [] and hooks.orchestrator.starts == []
    # Asked only after authentication: an unsigned keyless call is still 401.
    assert (await post(hooks, hook, body, {})).status_code == 401


async def test_keyless_header_key_calls_are_each_their_own_firing(hooks: Hooks) -> None:
    """Contract M11 section 2: without a delivery key each request is its own firing (L57)."""
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    first = await post(hooks, hook, b"{}", keyed(hook))
    second = await post(hooks, hook, b"{}", keyed(hook))
    assert first.status_code == second.status_code == 202
    assert first.json()["run_id"] != second.json()["run_id"]
    keys = [f["firing_key"] for f in hooks.firings(hook)]
    assert len(set(keys)) == 2 and all(k.startswith("auto:") for k in keys)


async def test_a_delivery_key_cannot_name_a_test_button_start(hooks: Hooks) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    assert (await post(hooks, hook, b"{}", keyed(hook, "test:t00"))).status_code == 202
    assert hooks.orchestrator.starts[0].firing_key == "delivery:test:t00"


async def test_a_malformed_delivery_key_is_refused_unechoed(hooks: Hooks) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    for bad in ("has space", "x" * 201):
        answer = await post(hooks, hook, b"{}", keyed(hook, bad))
        assert answer.status_code == 400 and bad not in answer.text
    assert hooks.firings(hook) == []


async def test_a_signed_call_is_checked_by_handle_through_m3(hooks: Hooks) -> None:
    tenant = hooks.wiring.rows.tenant()
    hook, secret = hooks.signing_hook(tenant)
    body = b'{"a": 1}'
    answer = await post(hooks, hook, body, signed(secret, body, key="k1"))
    assert answer.status_code == 202, answer.text
    [(handle, endpoint)] = hooks.signing.calls
    assert hooks.wiring.vault.secrets[handle].value == secret
    assert endpoint == str(hook.endpoint)
    assert hooks.orchestrator.starts[0].ctx.tenant_id == from_uuid(tenant, "ten")


async def test_a_bad_signature_is_401_before_any_firing(hooks: Hooks) -> None:
    hook, secret = hooks.signing_hook(hooks.wiring.rows.tenant())
    body = b'{"a": 1}'
    good = signed(secret, body, key="k1")
    cases = [
        signed("another secret", body),
        {**good, "OAF-Webhook-Signature": "v1=" + "0" * 64},
        {**good, "OAF-Webhook-Signature": "sha256=" + good["OAF-Webhook-Signature"][3:]},
        {k: v for k, v in good.items() if k != "OAF-Webhook-Signature"},
        {k: v for k, v in good.items() if k != "OAF-Webhook-Timestamp"},
        # The delivery key is signed: changing or stripping it breaks the signature.
        {**good, "Idempotency-Key": "k2"},
        {k: v for k, v in good.items() if k != "Idempotency-Key"},
        # A header key is not a signature.
        {"OAF-Webhook-Key": secret},
    ]
    for headers in cases:
        answer = await post(hooks, hook, body, headers)
        assert answer.status_code == 401, headers
    # The body is signed too.
    assert (await post(hooks, hook, b'{"a": 2}', good)).status_code == 401
    assert hooks.firings(hook) == [] and hooks.orchestrator.starts == []
    # The control: the unaltered call is accepted, so each refusal above was the alteration's.
    assert (await post(hooks, hook, body, good)).status_code == 202


async def test_a_signature_bound_to_another_endpoint_is_refused(hooks: Hooks) -> None:
    rows = hooks.wiring.rows
    hook_a, secret_a = hooks.signing_hook(rows.tenant())
    hook_b, _ = hooks.signing_hook(rows.tenant())
    # B's endpoint row pointed at A's handle: M3 checks the handle's bound endpoint.
    rows.su.execute(
        "UPDATE m11_triggers.webhook_endpoints SET secret_id = (SELECT secret_id FROM "
        "m11_triggers.webhook_endpoints WHERE id = %s) WHERE id = %s",
        (hook_a.endpoint, hook_b.endpoint),
    )
    assert (await post(hooks, hook_b, b"{}", signed(secret_a, b"{}"))).status_code == 401
    assert hooks.firings(hook_b) == []


async def test_a_stale_signed_call_is_refused_before_m3_is_asked(hooks: Hooks) -> None:
    hook, secret = hooks.signing_hook(hooks.wiring.rows.tenant())
    for stamp in (NOW - 301, NOW + 301):
        answer = await post(hooks, hook, b"{}", signed(secret, b"{}", stamp=stamp))
        assert answer.status_code == 401
    assert hooks.signing.calls == [] and hooks.firings(hook) == []
    # The same captured call, replayed inside the window under its key, is the same firing.
    call = signed(secret, b"{}", stamp=NOW - 299, key="once")
    first = await post(hooks, hook, b"{}", call)
    hooks.clock[0] = NOW + 1
    again = await post(hooks, hook, b"{}", call)
    assert first.status_code == again.status_code == 202
    assert first.json() == again.json() and len(hooks.orchestrator.starts) == 1
    hooks.clock[0] = NOW + 2
    assert (await post(hooks, hook, b"{}", call)).status_code == 401


class WireM3:
    """M3's listener as ``SigningClient`` reaches it: each request crosses as JSON, the way the
    adapter sends it, and is answered as M3 answers (oaf-api#432): every non-match is ``False``,
    never an error, and no tenant is needed."""

    def __init__(self, wiring: Wiring) -> None:
        self.vault = wiring.vault
        self.requests: list[VerifyWebhookSignature] = []
        self.unavailable = False

    async def verify_webhook_signature(
        self, request: VerifyWebhookSignature
    ) -> WebhookSignatureVerdict:
        crossed = VerifyWebhookSignature.model_validate_json(request.model_dump_json())
        self.requests.append(crossed)
        if self.unavailable:
            raise ApiError("vault.unavailable", status=503)
        stored = self.vault.secrets.get(crossed.secret_id)
        key = (
            stored.value
            if stored is not None
            and stored.purpose == "webhook_signing"
            and stored.bound_ref == crossed.endpoint_id
            else secrets.token_hex(32)
        )
        expected = hmac.new(key.encode(), bytes(crossed.message), hashlib.sha256).digest()
        valid = hmac.compare_digest(expected, bytes(crossed.signature)) and stored is not None
        return WebhookSignatureVerdict(valid=valid)


async def test_a_signed_call_is_verified_end_to_end_through_the_m3_client(
    wiring: Wiring, run_committed: str
) -> None:
    """oaf-api#429: the production ``SigningClient`` behind the real route and handler. A signed
    call starts its run (202) with the request sent **without a tenant** (A79 never answers one)
    and carrying the handle, the endpoint and the exact signed bytes; a wrong signature, another
    endpoint's handle and a handle M3 no longer has are 401 with no firing; M3 unavailable is 503.
    Signing-secret endpoints no longer answer 503 by default."""
    m3 = WireM3(wiring)
    clock = [NOW]
    handler, client = build(wiring, wiring.orchestrator, SigningClient(m3), lambda: clock[0])  # type: ignore[arg-type]
    hooks = Hooks(wiring, client, Signing(wiring), wiring.orchestrator, handler, clock)
    tenant = wiring.rows.tenant()
    hook, secret = hooks.signing_hook(tenant)
    other, other_secret = hooks.signing_hook(tenant)
    [handle] = [h for h, s in wiring.vault.secrets.items() if s.bound_ref == str(hook.endpoint)]
    async with client:
        body = b'{"order": 1}'
        answer = await post(hooks, hook, body, signed(secret, body, key="d-1"))
        assert answer.status_code == 202, answer.text
        sent = m3.requests[-1]
        assert sent.tenant_id is None
        assert (sent.secret_id, sent.endpoint_id) == (handle, str(hook.endpoint))
        assert bytes(sent.message) == b"v1:" + str(int(NOW)).encode() + b":d-1:" + body
        assert len(wiring.orchestrator.starts) == 1

        wrong = await post(hooks, hook, body, signed("whsec-wrong", body, key="d-2"))
        # The other endpoint's secret signing a call to this endpoint: its handle is not this
        # endpoint's, so M3 answers false.
        crossed = await post(hooks, hook, body, signed(other_secret, body, key="d-3"))
        del wiring.vault.secrets[handle]
        gone = await post(hooks, hook, body, signed(secret, body, key="d-4"))
        for refused in (wrong, crossed, gone):
            assert refused.status_code == 401, refused.text
        assert len(wiring.orchestrator.starts) == 1

        m3.unavailable = True
        down = await post(hooks, other, body, signed(other_secret, body, key="d-5"))
        assert down.status_code == 503 and down.json()["error"]["code"] == "webhook.unavailable"
    assert len(wiring.orchestrator.starts) == 1


async def test_a_signature_endpoint_answers_503_when_m3_cannot_check_it(
    wiring: Wiring, run_committed: str
) -> None:
    clock = [NOW]
    handler, client = build(wiring, wiring.orchestrator, UndeclaredSigning(), lambda: clock[0])
    hooks = Hooks(wiring, client, Signing(wiring), wiring.orchestrator, handler, clock)
    hook, secret = hooks.signing_hook(wiring.rows.tenant())
    async with client:
        answer = await post(hooks, hook, b"{}", signed(secret, b"{}"))
        assert answer.status_code == 503 and answer.json()["error"]["code"] == "webhook.unavailable"
        assert answer.headers["Retry-After"] == "5"
        # Still refused 401 by the header checks first: nothing is ever accepted unchecked.
        assert (await post(hooks, hook, b"{}", {})).status_code == 401
    assert hooks.firings(hook) == [] and wiring.orchestrator.starts == []


# --- limits --------------------------------------------------------------------------------


async def test_over_the_per_minute_limit_answers_429_with_retry_after(hooks: Hooks) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant(), max_starts_per_minute=2)
    answers = [await post(hooks, hook, b"{}", keyed(hook)) for _ in range(3)]
    assert [a.status_code for a in answers] == [202, 202, 429]
    assert answers[2].json()["error"]["code"] == "webhook.rate_limited"
    assert 1 <= int(answers[2].headers["Retry-After"]) <= 60
    assert len(hooks.orchestrator.starts) == 2
    assert [f["outcome"] for f in hooks.firings(hook)] == ["started", "started", "limited"]
    assert hooks.firings(hook)[2]["payload"] is None


async def test_a_max_running_refusal_is_429_at_once_and_revokes_the_credential(
    hooks: Hooks,
) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    hooks.orchestrator.refuse_with = "run.trigger_limit_reached"
    answer = await post(hooks, hook, b"{}", keyed(hook))
    assert (
        answer.status_code == 429 and answer.json()["error"]["code"] == "webhook.too_many_running"
    )
    assert answer.headers["Retry-After"] == "5"
    [firing] = hooks.firings(hook)
    assert (firing["outcome"], firing["limit_hit"]) == ("limited", "max_running")
    assert hooks.live_credentials(hook) == 0
    [limited] = hooks.events(hook, "trigger.trigger.limited")
    assert limited["limit"] == "max_running"


@dataclass
class FloodOrchestrator:
    """M9's ``max_running`` over runs that end shortly after they start."""

    starts: int = 0
    running: int = 0
    peak: int = 0

    async def start_triggered_run(
        self,
        ctx: TenantContext,
        trigger_id: str,
        firing_key: str,
        input: dict[str, Any],
        limits: TriggerLimits,
        run_id: str,
        target: TriggerTarget,
        source_node_id: str | None,
    ) -> TriggeredRunRef:
        if self.running >= limits.max_running:
            raise ApiError("run.trigger_limit_reached", status=429)
        self.starts += 1
        self.running += 1
        self.peak = max(self.peak, self.running)
        asyncio.get_running_loop().call_later(0.05, self._end)
        return TriggeredRunRef(run_id=run_id, created=True)

    def _end(self) -> None:
        self.running -= 1

    async def await_trigger_response(
        self, ctx: TenantContext, trigger_id: str, run_id: str, timeout_s: float
    ) -> TriggerResponse | None:
        return None


async def test_webhook_flood_of_500_calls_starts_at_most_the_limits(
    wiring: Wiring, run_committed: str
) -> None:
    flood = FloodOrchestrator()
    handler, client = build(wiring, flood, Signing(wiring), time.time)
    hook = wiring.rows.webhook(wiring.rows.tenant(), max_running=5, max_starts_per_minute=20)
    async with client:
        answers = await asyncio.gather(
            *(
                client.post(f"/v1/hooks/{hook.token}", content=b"{}", headers=keyed(hook))
                for _ in range(500)
            )
        )
    codes = [a.status_code for a in answers]
    assert set(codes) <= {202, 429}
    assert codes.count(202) == flood.starts <= 20
    assert flood.peak <= 5
    assert all("Retry-After" in a.headers for a in answers if a.status_code == 429)


# --- unknown outcomes and with-result ------------------------------------------------------


async def test_a_lost_answer_for_a_committed_run_is_202(hooks: Hooks) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    hooks.orchestrator.lose_answer = True
    hooks.orchestrator.commit_then_lose = True
    answer = await post(hooks, hook, b"{}", keyed(hook, "lost-1"))
    assert answer.status_code == 202
    [firing] = hooks.firings(hook)
    assert firing["outcome"] == "started" and hooks.live_credentials(hook) == 0


async def test_a_lost_answer_for_a_run_that_never_committed_is_503_then_retried_once(
    hooks: Hooks,
) -> None:
    hook = hooks.wiring.rows.webhook(hooks.wiring.rows.tenant())
    hooks.orchestrator.lose_answer = True
    answer = await post(hooks, hook, b"{}", keyed(hook, "lost-2"))
    assert answer.status_code == 503 and answer.json()["error"]["code"] == "webhook.unavailable"
    assert "Retry-After" in answer.headers
    [firing] = hooks.firings(hook)
    assert firing["outcome"] == "abandoned" and hooks.live_credentials(hook) == 0
    hooks.orchestrator.lose_answer = False
    retried = await post(hooks, hook, b"{}", keyed(hook, "lost-2"))
    assert retried.status_code == 202
    assert retried.json()["run_id"] == from_uuid(firing["run_id"], "run")
    assert len(hooks.firings(hook)) == 1


async def test_with_result_answers_the_runs_response_or_202_on_timeout(hooks: Hooks) -> None:
    hook = hooks.wiring.rows.webhook(
        hooks.wiring.rows.tenant(), response_mode="with_result", timeout_s=7
    )
    hooks.orchestrator.response = TriggerResponse(status=201, body={"ok": True})
    answer = await post(hooks, hook, b"{}", keyed(hook))
    assert answer.status_code == 201
    assert answer.json() == {"ok": True}
    [(_, run_id, timeout, live)] = hooks.orchestrator.waits
    assert timeout == 7.0 and live  # waited under the firing's credential, still live
    hooks.orchestrator.response = None
    timed_out = await post(hooks, hook, b"{}", keyed(hook))
    assert timed_out.status_code == 202
    assert hooks.live_credentials(hook) == 0
    assert run_id == hooks.orchestrator.starts[0].run_id


async def test_with_result_sends_the_replys_status_body_and_allow_listed_headers(
    hooks: Hooks,
) -> None:
    """M11 section 2 *Webhook* (glue#362): the caller gets M9's status, body and allow-listed
    headers, and nothing else of M9's -- even when the headers reached M11 without going through
    ``TriggerResponse``'s own validation, which a ``model_copy(update=...)`` skips."""
    hook = hooks.wiring.rows.webhook(
        hooks.wiring.rows.tenant(), response_mode="with_result", timeout_s=7
    )
    hooks.orchestrator.response = TriggerResponse(
        status=418,
        headers={"Content-Type": "application/problem+json", "Set-Cookie": "sid=validated"},
        body={"answered": "planted"},
    )
    answer = await post(hooks, hook, b"{}", keyed(hook))
    assert answer.status_code == 418
    assert answer.json() == {"answered": "planted"}
    assert answer.headers["content-type"] == "application/problem+json"
    assert "set-cookie" not in answer.headers

    unvalidated = TriggerResponse(status=200, body="plain words").model_copy(
        update={
            "headers": {
                "Content-Type": "text/plain; charset=utf-8",
                "Cache-Control": "no-store\r\nSet-Cookie: sid=smuggled",
                "Set-Cookie": "sid=unvalidated",
                "X-Tenant": "leak",
            }
        }
    )
    hooks.orchestrator.response = unvalidated
    answer = await post(hooks, hook, b"{}", keyed(hook))
    assert answer.status_code == 200
    assert answer.text == "plain words"
    assert answer.headers["content-type"] == "text/plain; charset=utf-8"
    assert "set-cookie" not in answer.headers
    assert "cache-control" not in answer.headers  # its value carried CR LF: dropped with its name
    assert "x-tenant" not in answer.headers
    assert hooks.live_credentials(hook) == 0


class HeldOrchestrator(Orchestrator):
    """The stand-in M9, whose start waits until the test lets it answer."""

    def __init__(self, su: psycopg.Connection) -> None:
        super().__init__(su)
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def start_triggered_run(
        self,
        ctx: TenantContext,
        trigger_id: str,
        firing_key: str,
        input: dict[str, Any],
        limits: TriggerLimits,
        run_id: str,
        target: TriggerTarget,
        source_node_id: str | None,
    ) -> TriggeredRunRef:
        self.entered.set()
        await self.release.wait()
        return await super().start_triggered_run(
            ctx, trigger_id, firing_key, input, limits, run_id, target, source_node_id
        )


async def test_a_cancelled_request_still_records_and_revokes(
    wiring: Wiring, run_committed: str
) -> None:
    held = HeldOrchestrator(wiring.su)
    handler, client = build(wiring, held, Signing(wiring), time.time)
    hook = wiring.rows.webhook(wiring.rows.tenant())
    async with client:
        request = asyncio.ensure_future(
            client.post(f"/v1/hooks/{hook.token}", content=b"{}", headers=keyed(hook, "c-1"))
        )
        await asyncio.wait_for(held.entered.wait(), 10)
        request.cancel()  # the caller goes away while M9's start is in flight
        with pytest.raises(asyncio.CancelledError):
            await request
        held.release.set()
        await asyncio.wait_for(handler.drain(), 10)
    [start] = held.starts
    assert start.credential_live
    found = wiring.su.execute(
        "SELECT f.outcome, f.payload, count(c.hash) FILTER (WHERE NOT c.revoked "
        "AND c.expires_at > now()) FROM m11_triggers.trigger_firings f "
        "LEFT JOIN oaf.credentials c ON c.bound_source_id = f.id "
        "WHERE f.trigger_id = %s GROUP BY f.outcome, f.payload",
        (hook.trigger,),
    ).fetchall()
    assert found == [("started", None, 0)]


async def test_shutdown_waits_for_a_firing_whose_caller_went_away(
    wiring: Wiring, run_committed: str
) -> None:
    """oaf-triggers#65: the listener's shutdown drains the firings before it ends, so a firing
    whose caller disconnected still records its outcome and revokes its credential."""
    held = HeldOrchestrator(wiring.su)
    handler, client = build(wiring, held, Signing(wiring), time.time)
    app = client._transport.app  # type: ignore[attr-defined]
    hook = wiring.rows.webhook(wiring.rows.tenant())
    async with client:
        request = asyncio.ensure_future(
            client.post(f"/v1/hooks/{hook.token}", content=b"{}", headers=keyed(hook, "s-1"))
        )
        await asyncio.wait_for(held.entered.wait(), 10)
        request.cancel()
        with pytest.raises(asyncio.CancelledError):
            await request

        async def stop() -> None:
            async with app.router.lifespan_context(app):
                pass

        stopping = asyncio.ensure_future(stop())
        await asyncio.sleep(0.3)
        assert not stopping.done()  # shutdown is waiting on the firing
        assert handler.running == 1
        held.release.set()
        await asyncio.wait_for(stopping, 10)
        assert handler.running == 0
    found = wiring.su.execute(
        "SELECT f.outcome, count(c.hash) FILTER (WHERE NOT c.revoked "
        "AND c.expires_at > now()) FROM m11_triggers.trigger_firings f "
        "LEFT JOIN oaf.credentials c ON c.bound_source_id = f.id "
        "WHERE f.trigger_id = %s GROUP BY f.outcome",
        (hook.trigger,),
    ).fetchall()
    assert found == [("started", 0)]


# --- what is never logged ------------------------------------------------------------------


async def test_no_payload_signature_key_or_secret_is_ever_logged(
    hooks: Hooks, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    rows = hooks.wiring.rows
    hook = rows.webhook(rows.tenant())
    signed_hook, secret = hooks.signing_hook(rows.tenant())
    marker = "payload-marker-" + secrets.token_hex(8)
    body = json.dumps({"m": marker}).encode()
    good_sig = signed(secret, body, key="log-1")
    await post(hooks, hook, body, keyed(hook))
    await post(hooks, hook, body, {"OAF-Webhook-Key": "wrong-" + marker})
    await post(hooks, signed_hook, body, good_sig)
    await post(hooks, signed_hook, body, {**good_sig, "OAF-Webhook-Signature": "v1=" + "a" * 64})
    hooks.orchestrator.lose_answer = True
    await post(hooks, hook, body, keyed(hook))
    hooks.orchestrator.lose_answer = False
    hashes = [
        r[0]
        for r in rows.su.execute(
            "SELECT hash FROM oaf.credentials WHERE tenant_id = ANY(%s)", (rows.tenants,)
        ).fetchall()
    ]
    logged = caplog.text
    for value in (marker, hook.header_key, secret, good_sig["OAF-Webhook-Signature"], *hashes):
        assert value not in logged
    assert len(hashes) >= 3  # the firing credentials existed, so the check above saw them


# --- one object per firing (ADR 0014 open bug class) --------------------------------------


async def test_worker_firing_state_never_crosses_tenants(hooks: Hooks) -> None:
    rows = hooks.wiring.rows
    tenants = [rows.tenant(), rows.tenant()]
    planted = [rows.webhook(t, max_starts_per_minute=6000, max_running=1000) for t in tenants]

    async def one(i: int) -> tuple[int, Any]:
        side = i % 2
        hook = planted[side]
        body = json.dumps({"side": side, "i": i}).encode()
        answer = await post(hooks, hook, body, keyed(hook, f"k{i}"))
        return side, answer

    answers = await asyncio.gather(*(one(i) for i in range(400)))
    assert all(a.status_code == 202 for _, a in answers), [a.text for _, a in answers][:3]
    assert len(hooks.orchestrator.starts) == 400
    for start in hooks.orchestrator.starts:
        side = start.input["side"]
        assert start.credential_live
        assert start.ctx.tenant_id == from_uuid(tenants[side], "ten")
        assert start.trigger_id == from_uuid(planted[side].trigger, "trg")
        assert start.firing_key == f"delivery:k{start.input['i']}"
    owners = dict(
        rows.su.execute(
            "SELECT run_id, tenant_id FROM m11_triggers.trigger_firings WHERE tenant_id = ANY(%s)",
            (tenants,),
        ).fetchall()
    )
    for side, answer in answers:
        assert owners[to_uuid(answer.json()["run_id"], "run")] == tenants[side]


async def test_the_firing_row_and_its_credential_stay_in_the_hooks_tenant(
    hooks: Hooks, su: psycopg.Connection
) -> None:
    tenant = hooks.wiring.rows.tenant()
    hook = hooks.wiring.rows.webhook(tenant)
    await post(hooks, hook, b"{}", keyed(hook))
    found = su.execute(
        "SELECT DISTINCT c.tenant_id FROM oaf.credentials c JOIN m11_triggers.trigger_firings f "
        "ON f.id = c.bound_source_id WHERE f.trigger_id = %s",
        (hook.trigger,),
    ).fetchall()
    assert found == [(tenant,)]
