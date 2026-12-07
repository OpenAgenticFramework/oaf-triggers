# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The webhook firing sequence of contract M11 section 2, after the call is authenticated.

The route (``oaf_triggers.webhooks.routes``) resolves the endpoint and checks the signature or key
**before the body is parsed**; this module does the rest, in the order the contract fixes:

1. ``oaf.enqueue_webhook_firing`` (A80), as the worker login with **no credential**, keyed on the
   endpoint row: it counts ``max_starts_per_minute``, decides a keyed retry by its row's state, and
   for a firing to start inserts it with a **pre-allocated run id** and mints the firing's bound
   ``job`` credential. In the same transaction ``oaf.firing_binding`` (A97) names the firing's
   tenant, read from the firing row by the definer: **no tenant ever comes from the request**.
2. ``M09.start_triggered_run`` under that credential, inside the request (R31). Refused at
   ``max_running`` -> 429 ``webhook.too_many_running`` at once. Started -> the outcome is recorded
   on the firing row under the same credential (``trigger.trigger.fired``), and only then is the
   202 sent; in with-result mode the handler first waits with ``M09.await_trigger_response`` up to
   the endpoint's timeout, and answers the response or, on timeout, the 202 (the run carries on).
   The response is sent as M9 answered it: its status, its body, and its headers put through the
   kernel's ``allowed_response_headers`` again here (M11 section 2 *Webhook*, amended by glue#362):
   M9's filter runs when a ``TriggerResponse`` is built, and neither ``model_copy(update=...)`` nor
   a mutation of ``headers`` in place goes back through it, so this hop is where the rule holds.
3. The credential is revoked before the answer, on **every** path. When M9's answer is lost,
   ``oaf.firing_outcome`` (A100) revokes every credential of the firing and asks M9 whether the run
   committed: committed -> 202; not committed -> 503 ``webhook.unavailable``; the lookup itself
   failing -> 503, the firing left ``pending`` and readable on ``listTriggerFirings``.

**One object per firing.** Each delivery's state lives in locals of ``fire`` and the ``_Firing`` it
builds, dropped when the call returns; the handler itself holds only engines and clients, so no
firing's tenant, credential or payload can reach another tenant's delivery (ADR 0014, open bug
class).

**A cancelled request finishes its firing.** ``fire`` runs the whole sequence in its own task and
waits on it through ``asyncio.shield``. When the caller goes away (the client disconnects, a
timeout fires) the waiting stops but the task does not: the start's outcome is still recorded,
the credential is still revoked, and a lost answer still goes to A100. A firing is never left
``pending`` with a live credential by a cancellation. The handler keeps a reference to each
running task until it ends, and ``drain`` waits for them: the public listener's shutdown
calls it, bounded, before it closes the clients and engines a firing uses (oaf-triggers#65).

**Nothing secret is logged.** The bearer value of the firing's credential is hashed at once and
dropped; logs name exception types only, never the payload, a header, the signature or a secret.
"""

import asyncio
import hashlib
import json
import logging
import secrets
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m09_orchestrator import (
    TriggerLimits,
    TriggerResponse,
    allowed_response_headers,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_triggers.ports import Orchestrator

__all__ = ["RETRY_AFTER_S", "Endpoint", "Reply", "WebhookHandler"]

logger = logging.getLogger("oaf_triggers.webhooks")

#: ``Retry-After`` when the database names no wait of its own (a refusal at ``max_running``, an
#: unknown outcome).
RETRY_AFTER_S = 5

_RESOLVE = text(
    "SELECT endpoint_id, auth_mode, header_key_hash, secret_id, response_mode, timeout_s "
    "FROM oaf.resolve_webhook_endpoint(:token)"
)
_ENQUEUE = text(
    "SELECT status, firing_id, run_id, trigger_id, credential, max_running, retry_after_s "
    "FROM oaf.enqueue_webhook_firing(:endpoint, :key, CAST(:payload AS jsonb))"
)
_BINDING = text("SELECT tenant_id FROM oaf.firing_binding(:firing)")
_LIMITS = text(
    "SELECT max_running, max_starts_per_minute, target_kind, target_id, target_version, "
    "source_node_id FROM m11_triggers.triggers WHERE id = :trigger"
)
_RECORD_STARTED = text(
    "UPDATE m11_triggers.trigger_firings SET outcome = 'started', payload = NULL, "
    "updated_at = now() WHERE id = :firing AND outcome = 'pending'"
)
_RECORD_LIMITED = text(
    "UPDATE m11_triggers.trigger_firings SET outcome = 'limited', limit_hit = 'max_running', "
    "payload = NULL, updated_at = now() WHERE id = :firing AND outcome = 'pending'"
)
_INSERT_EVENT = text(
    "INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload) "
    "VALUES (:tenant, :trigger, :type, CAST(:payload AS jsonb))"
)
_REVOKE_OWN = text("SELECT oaf.revoke_current_bound_job_credential()")
_OUTCOME = text("SELECT committed, run_id FROM oaf.firing_outcome(:firing)")


@dataclass(frozen=True)
class Endpoint:
    """What A79 answers for a live endpoint: never a tenant, never a trigger id."""

    id: uuid.UUID
    auth_mode: str
    header_key_hash: str | None
    secret_id: str | None
    response_mode: str
    timeout_s: int


@dataclass(frozen=True)
class Reply:
    """What ``receiveWebhook`` sends: a body, or an error code; ``Retry-After`` when set.

    ``headers`` is only ever a with-result reply's, already through the allow-list.
    """

    status: int
    body: Any = None
    code: str | None = None
    retry_after: int | None = None
    headers: dict[str, str] = field(default_factory=dict)

    @classmethod
    def accepted(cls, run_id: str) -> "Reply":
        # Gaps G20: the status URL is M9's run, readable only with a credential of the tenant.
        return cls(202, {"run_id": run_id, "status_url": f"/v1/runs/{run_id}"})

    @classmethod
    def answered(cls, response: TriggerResponse) -> "Reply":
        """M9's response as the caller gets it: its status, its body, its allow-listed headers.

        A name outside the allow-list, or a value that is not an HTTP field value, is dropped and
        the reply still sent. A value of another type under an allow-listed name can only arrive
        past validation, and is dropped too: nothing but a string is written into a header.
        """
        raw = response.headers if isinstance(response.headers, Mapping) else {}
        kept = allowed_response_headers(raw)
        headers = {name: value for name, value in kept.items() if isinstance(value, str)}
        return cls(response.status, response.body, headers=headers)

    @classmethod
    def refused(cls, code: str, status: int, retry_after: int | None = None) -> "Reply":
        return cls(status, code=code, retry_after=retry_after)


@dataclass
class _Firing:
    """One delivery's state, from A80's answer to the reply; dropped with the call."""

    id: uuid.UUID
    trigger: uuid.UUID
    tenant: uuid.UUID
    run_id: str
    key: str
    job: TenantContext = field(repr=False)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _unavailable() -> Reply:
    return Reply.refused("webhook.unavailable", 503, RETRY_AFTER_S)


class WebhookHandler:
    """Resolve, enqueue, start, record, revoke, answer: the no-credential and firing steps."""

    def __init__(
        self,
        *,
        engine: AsyncEngine,
        worker_engine: AsyncEngine,
        orchestrator: Orchestrator,
    ) -> None:
        # ``engine`` is the listener's login (``oaf_app``): it reads the trigger's limits and
        # revokes the firing's own credential under that credential. ``worker_engine`` is
        # ``oaf_worker``, the login the no-credential definers are granted to, which also records
        # the firing's outcome under the firing's credential.
        self._engine = engine
        self._worker = worker_engine
        self._orchestrator = orchestrator
        # Task references only, so a running firing is not collected: never a firing's state.
        self._running: set[asyncio.Task[Reply]] = set()
        # The earliest end any bounded ``drain`` was given (loop time), shared by later calls.
        self._drain_deadline: float | None = None

    @property
    def running(self) -> int:
        """How many firings are still running, including those whose caller went away."""
        return len(self._running)

    async def drain(self, timeout_s: float | None = None) -> bool:
        """Wait for every firing still running, including those whose caller went away.

        ``True`` once none is left. With ``timeout_s``, at most that long: ``False`` when the bound
        expires first, logged as its own outcome with the number still running. A later bounded
        call keeps the earliest end already given, so draining twice at shutdown waits one bound.
        Waiting never cancels a firing -- ``asyncio.wait`` leaves its tasks alone when the bound
        expires or the drain itself is cancelled, where a ``gather`` under a timeout would cancel
        every child -- so a firing the bound gave up on still runs for as long as the process does.
        """
        loop = asyncio.get_running_loop()
        deadline = None
        if timeout_s is not None:
            # One bound for the process, not one per call: shutdown drains in the listener's
            # lifespan and again in ``__main__``, and the second must not wait a second bound out.
            end = loop.time() + timeout_s
            if self._drain_deadline is None or end < self._drain_deadline:
                self._drain_deadline = end
            deadline = self._drain_deadline
        while self._running:
            remaining = None if deadline is None else deadline - loop.time()
            if remaining is not None and remaining <= 0:
                logger.warning(
                    "webhook drain bound of %ss expired with %d firing(s) still running",
                    timeout_s,
                    len(self._running),
                )
                return False
            done, _pending = await asyncio.wait(set(self._running), timeout=remaining)
            for task in done:
                # Retrieved so a firing whose caller went away does not log "never retrieved";
                # ``fire`` already answered (or abandoned) its caller.
                if not task.cancelled():
                    task.exception()
        return True

    async def resolve(self, token: str) -> Endpoint | None:
        """A79 with no credential: the live endpoint for a URL token, or ``None``."""
        async with no_tenant_transaction(self._worker) as conn:
            row = (await conn.execute(_RESOLVE, {"token": token})).one_or_none()
        if row is None:
            return None
        return Endpoint(
            id=row.endpoint_id,
            auth_mode=row.auth_mode,
            header_key_hash=row.header_key_hash,
            secret_id=row.secret_id,
            response_mode=row.response_mode,
            timeout_s=row.timeout_s,
        )

    async def fire(
        self, endpoint: Endpoint, key: str | None, payload: dict[str, Any], request_id: str
    ) -> Reply:
        """Steps 1-3 above for an authenticated call whose body has been parsed.

        Shielded: a cancellation of the caller leaves the firing to finish in its own task.
        """
        task = asyncio.ensure_future(self._fire(endpoint, key, payload, request_id))
        self._running.add(task)
        task.add_done_callback(self._running.discard)
        return await asyncio.shield(task)

    async def _fire(
        self, endpoint: Endpoint, key: str | None, payload: dict[str, Any], request_id: str
    ) -> Reply:
        # A keyless call is its own firing (contract M11 section 2; only a header-key call can be
        # keyless, the route refuses a signed one). Its key is made here rather than by A80 so
        # that M9 deduplicates the start on the same key the firing row holds.
        key = key if key is not None else f"auto:{secrets.token_hex(16)}"
        async with no_tenant_transaction(self._worker) as conn:
            row = (
                await conn.execute(
                    _ENQUEUE, {"endpoint": endpoint.id, "key": key, "payload": _json(payload)}
                )
            ).one()
            tenant = None
            if row.status == "start":
                tenant = (await conn.execute(_BINDING, {"firing": row.firing_id})).scalar_one()
        status = row.status
        if status == "not_found":
            # Disabled, deleted or suspended between the resolve and now: the same 404.
            return Reply.refused("webhook.address_not_found", 404)
        if status == "limited":
            return Reply.refused("webhook.rate_limited", 429, row.retry_after_s or RETRY_AFTER_S)
        if status == "in_progress":
            return Reply.refused(
                "webhook.delivery_in_progress", 503, row.retry_after_s or RETRY_AFTER_S
            )
        if status == "refused":
            return Reply.refused("webhook.too_many_running", 429, RETRY_AFTER_S)
        if status == "started":
            return Reply.accepted(from_uuid(row.run_id, "run"))
        if status != "start" or tenant is None or row.credential is None:
            logger.error("unexpected enqueue answer: %s", status)
            return _unavailable()

        bearer: str | None = row.credential
        assert bearer is not None
        job = TenantContext(
            tenant_id=from_uuid(tenant, "ten"),
            actor=Actor(kind="job", id=from_uuid(row.firing_id, "frg")),
            credential="job",
            credential_hash=SecretStr(_sha256(bearer)),
            source="system",
            request_id=request_id,
        )
        bearer = None
        firing = _Firing(
            id=row.firing_id,
            trigger=row.trigger_id,
            tenant=tenant,
            run_id=from_uuid(row.run_id, "run"),
            key=key,
            job=job,
        )
        return await self._start(firing, endpoint, payload)

    async def _start(self, firing: _Firing, endpoint: Endpoint, payload: dict[str, Any]) -> Reply:
        trigger_id = from_uuid(firing.trigger, "trg")
        try:
            async with scoped_transaction(self._engine, firing.job) as conn:
                found = (await conn.execute(_LIMITS, {"trigger": firing.trigger})).one()
            limits = TriggerLimits(
                max_running=found.max_running, max_starts_per_minute=found.max_starts_per_minute
            )
            target = TriggerTarget(
                kind=found.target_kind, id=found.target_id, version=found.target_version
            )
            source_node_id = found.source_node_id
        except Exception as exc:  # noqa: BLE001 - nothing was started; A100 closes the firing
            # Without the row's pin there is nothing M9 would start (oaf-kernel#216): no start,
            # and the firing is closed as any start whose answer is unknown.
            logger.warning("firing trigger not read: %s", type(exc).__name__)
            return await self._after_unknown_start(firing)
        # The firing key M9 deduplicates on carries the source, so a delivery key can never name
        # a test-button start (``test:…``) or, later, a schedule slot or a watcher item.
        m9_key = f"delivery:{firing.key}"
        try:
            await self._orchestrator.start_triggered_run(
                firing.job,
                trigger_id,
                m9_key,
                payload,
                limits,
                firing.run_id,
                target,
                source_node_id,
            )
        except ApiError as exc:
            if exc.code == "run.trigger_limit_reached":
                await self._finish(firing, started=False)
                return Reply.refused("webhook.too_many_running", 429, RETRY_AFTER_S)
            return await self._after_unknown_start(firing)
        except Exception as exc:  # noqa: BLE001 - the answer is lost, not the start
            logger.warning("start answer lost: %s", type(exc).__name__)
            return await self._after_unknown_start(firing)

        response = None
        recorded = revoked = False
        try:
            recorded = await self._record(firing, started=True)
            if endpoint.response_mode == "with_result":
                response = await self._await_response(firing, trigger_id, endpoint.timeout_s)
        finally:
            revoked = await self._revoke(firing)
        if not (recorded and revoked):
            # A100 revokes every credential of the firing again and records the outcome from
            # M9's own answer; the run committed, so it records ``started``.
            await self._outcome_or_none(firing.id)
        if response is not None:
            return Reply.answered(response)
        return Reply.accepted(firing.run_id)

    async def _await_response(
        self, firing: _Firing, trigger_id: str, timeout_s: int
    ) -> TriggerResponse | None:
        try:
            return await self._orchestrator.await_trigger_response(
                firing.job, trigger_id, firing.run_id, float(timeout_s)
            )
        except Exception as exc:  # noqa: BLE001 - a wait that fails is a wait that timed out
            logger.warning("trigger response wait ended: %s", type(exc).__name__)
            return None

    async def _after_unknown_start(self, firing: _Firing) -> Reply:
        """M9's answer is lost or odd: revoke every credential, ask whether the run committed."""
        committed = await self._outcome_or_none(firing.id)
        if committed:
            return Reply.accepted(firing.run_id)
        return _unavailable()

    async def _finish(self, firing: _Firing, *, started: bool) -> None:
        recorded = revoked = False
        try:
            recorded = await self._record(firing, started=started)
        finally:
            revoked = await self._revoke(firing)
        if not (recorded and revoked):
            await self._outcome_or_none(firing.id)

    async def _record(self, firing: _Firing, *, started: bool) -> bool:
        """The outcome on the firing row and its event, under the firing's own credential."""
        trigger_id = from_uuid(firing.trigger, "trg")
        if started:
            statement = _RECORD_STARTED
            event = ("trigger.trigger.fired", {"firing_key": firing.key, "run_id": firing.run_id})
        else:
            statement = _RECORD_LIMITED
            event = ("trigger.trigger.limited", {"firing_key": firing.key, "limit": "max_running"})
        try:
            async with scoped_transaction(self._worker, firing.job) as conn:
                await conn.execute(statement, {"firing": firing.id})
                await conn.execute(
                    _INSERT_EVENT,
                    {
                        "tenant": firing.tenant,
                        "trigger": firing.trigger,
                        "type": event[0],
                        "payload": _json({"trigger_id": trigger_id, **event[1]}),
                    },
                )
        except Exception as exc:  # noqa: BLE001 - recorded by A100 instead
            logger.warning("firing outcome not recorded: %s", type(exc).__name__)
            return False
        return True

    async def _revoke(self, firing: _Firing) -> bool:
        try:
            async with scoped_transaction(self._engine, firing.job) as conn:
                await conn.execute(_REVOKE_OWN)
        except Exception as exc:  # noqa: BLE001 - A100 revokes every credential of the firing
            logger.warning("firing credential not revoked: %s", type(exc).__name__)
            return False
        return True

    async def _outcome_or_none(self, firing_id: uuid.UUID) -> bool | None:
        """A100 with no credential; ``None`` when even the lookup cannot be answered."""
        try:
            async with no_tenant_transaction(self._worker) as conn:
                found = (await conn.execute(_OUTCOME, {"firing": firing_id})).one_or_none()
        except Exception as exc:  # noqa: BLE001 - the firing stays pending, readable later
            logger.warning("firing outcome lookup failed: %s", type(exc).__name__)
            return None
        return bool(found is not None and found[0])
