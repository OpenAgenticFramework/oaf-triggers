# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The two listeners of ``oaf-triggers`` (contract M11 section 3, phase 2 Gaps G5).

* ``create_app``: the public listener (``:8004``). ``oaf-api``'s gateway routes ``/v1/triggers…``
  and ``/v1/hooks/…`` here, because the webhook sequence has to run where M11's firing definers are
  called. It serves the trigger administration routes (``oaf_triggers.admin.routes``),
  ``receiveWebhook`` (``oaf_triggers.webhooks.routes``) and the operator's inbound-email settings
  (``oaf_triggers.admin.inbound_email``, phase 4).
* ``create_internal_app``: the internal listener (``:9000``), serving ``TriggersInternalV1``
  (``oaf_triggers.internal``) over ADR 0020 internal calls: M6's ``set_triggers_enabled_for`` on
  publish and stop (oaf-triggers#30). Phase 4's M17 inbound-mail settings come with their own
  declaration.

The service's outward calls -- M01's ``authorize``, M03's secret operations and
``verify_webhook_signature``, M09's ``start_triggered_run`` and ``await_trigger_response``, and
M13's ``record_audit``, and M06's ``current_published`` -- are supplied by the caller in tests and
otherwise built from the settings (``oaf_triggers.clients``). A process with no service token
refuses to start (``SettingError``) rather than failing every request.
"""

import asyncio
import time
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager

from fastapi import FastAPI
from oaf_kernel.contracts.m11_triggers import TriggersInternalV1
from oaf_kernel.db import create_engine
from oaf_kernel.errors import install_error_handler
from oaf_kernel.internal import mount_internal
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_triggers.admin.inbound_email import InboundEmailSettingsService, inbound_email_router
from oaf_triggers.admin.routes import trigger_router
from oaf_triggers.admin.service import TriggerService
from oaf_triggers.clients import Clients, UndeclaredSigning, build_clients
from oaf_triggers.internal import TriggersInternal, internal_context
from oaf_triggers.ports import WebhookSigning
from oaf_triggers.settings import Settings
from oaf_triggers.webhooks.handler import WebhookHandler
from oaf_triggers.webhooks.routes import hook_router

#: This module's own schema. It holds the two idempotency tables the internal adapter deduplicates
#: mutating calls with (ADR 0020 point 6), created by ``migrations`` 0001.
SCHEMA = "m11_triggers"

__all__ = ["SCHEMA", "create_app", "create_internal_app"]


def _lifespan(
    clients: Clients | None,
    *,
    hooks: WebhookHandler | None = None,
    engines: Sequence[AsyncEngine] = (),
    drain_s: float | None = None,
) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:
    """When the listener stops: drain the webhook firings, then close what this module built.

    The order is the point (oaf-triggers#65). A firing outlives its caller (``fire`` shields it),
    so at shutdown the firings still running are exactly the ones no request is waiting for, and
    uvicorn's own wait for open connections does not see them. They use the clients and the
    engines, so ``hooks.drain`` runs first, bounded by ``drain_s``; only then are the clients this
    module built closed and the engines it built disposed -- those, and never one a caller passed.
    A drain whose bound expires is logged by the handler and shutdown carries on.
    """

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await drain_then_close(hooks, drain_s, clients, engines)

    return lifespan


async def drain_then_close(
    hooks: WebhookHandler | None,
    drain_s: float | None,
    clients: Clients | None,
    engines: Sequence[AsyncEngine],
) -> None:
    """Drain the webhook firings (bounded by ``drain_s``), then close ``clients`` and dispose
    ``engines``, as **one step that a cancellation cannot reorder** (oaf-triggers#65, review round
    1). It runs in its own task: a caller cancelled while the drain waits -- a second signal, the
    loop winding down -- waits on for that task, which closes only after the drain has ended or
    its bound expired, and then sees its cancellation. Without that, the caller's ``finally`` would
    close the clients and engines under a firing still running. The drain is bounded, so so is this.
    """

    async def step() -> None:
        try:
            if hooks is not None:
                await hooks.drain(drain_s)
        finally:
            if clients is not None:
                await clients.aclose()
            for engine in engines:
                await engine.dispose()

    task = asyncio.ensure_future(step())
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        raise asyncio.CancelledError
    task.result()


def _service(
    settings: Settings, engine: AsyncEngine
) -> tuple[TriggerService, WebhookHandler, Clients, AsyncEngine]:
    clients = build_clients(settings)
    worker = create_engine(settings.worker_conninfo_url(), pool_pre_ping=True)
    hooks = WebhookHandler(engine=engine, worker_engine=worker, orchestrator=clients.orchestrator)
    service = TriggerService(
        engine=engine,
        worker_engine=worker,
        identity=clients.identity,
        vault=clients.vault,
        orchestrator=clients.orchestrator,
        audit=clients.audit,
        agents=clients.agents,
        workflows=clients.workflows,
        public_url=settings.public_url,
        egress=clients.egress,
    )
    return service, hooks, clients, worker


def create_app(
    settings: Settings | None = None,
    *,
    engine: AsyncEngine | None = None,
    service: TriggerService | None = None,
    hooks: WebhookHandler | None = None,
    signing: WebhookSigning | None = None,
    inbound: InboundEmailSettingsService | None = None,
    clock: Callable[[], float] = time.time,
) -> FastAPI:
    """The public listener: ``uvicorn oaf_triggers.app:create_app --factory --port 8004``.

    Tests pass ``service`` (and ``hooks`` and ``signing`` to reach the webhook route); otherwise
    each is built from the settings.
    """
    settings = settings or Settings()
    built: list[AsyncEngine] = []
    if engine is None:
        engine = create_engine(settings.database_conninfo_url(), pool_pre_ping=True)
        built.append(engine)
    clients = None
    if service is None:
        service, hooks, clients, worker = _service(settings, engine)
        built.append(worker)
        signing = clients.signing
        inbound = InboundEmailSettingsService(engine=engine, audit=clients.installation_audit)
    app = FastAPI(
        title="oaf-triggers",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan(clients, hooks=hooks, engines=built, drain_s=settings.webhook_drain_s),
    )
    install_error_handler(app)
    app.include_router(trigger_router(engine=engine, service=service))
    if inbound is not None:
        app.include_router(inbound_email_router(engine=engine, service=inbound))
    if hooks is not None:
        signing = signing or UndeclaredSigning()
        app.include_router(hook_router(handler=hooks, signing=signing, clock=clock))

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.state.engine = engine
    app.state.service = service
    app.state.hooks = hooks
    return app


def create_internal_app(
    settings: Settings | None = None,
    *,
    engine: AsyncEngine | None = None,
    service: TriggerService | None = None,
) -> FastAPI:
    """The internal listener: ``uvicorn oaf_triggers.app:create_internal_app --factory --port
    9000``, serving ``TriggersInternalV1`` on ``/internal/m11/v1/…``. Tests pass ``engine`` and
    ``service``; otherwise each is built from the settings."""
    settings = settings or Settings()
    engine = engine or create_engine(settings.database_conninfo_url(), pool_pre_ping=True)
    clients = None
    if service is None:
        service, _hooks, clients, _worker = _service(settings, engine)
    app = FastAPI(
        title="oaf-triggers-internal",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan(clients),
    )
    install_error_handler(app)
    mount_internal(
        app,
        "m11",
        1,
        TriggersInternal(service),
        TriggersInternalV1,
        engine=engine,
        context_resolver=internal_context,
        idempotency_schema=SCHEMA,
    )
    app.state.engine = engine
    app.state.service = service
    return app
