# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-triggers``: the public trigger API, the internal listener, the schedule loop, the watcher
loop and the tenancy lifecycle consumer, in one process.

``oaf-triggers smtp`` (phase 4, P4S-29) is the inbound-email process instead: the SMTP listener on
port 2525 and the email intake loop, both on the trigger service's firing login. Compose starts it
under a profile that is off by default, so ``docker compose up`` needs no mail setup.

The loops run beside the listeners so a stack that runs ``oaf-triggers`` gets schedules without a
second service. Each loop logs a failed pass by type and carries on; none of them ends the process.
"""

import asyncio
import logging
import signal
import sys
from collections.abc import Awaitable, Callable, Sequence

import uvicorn
from oaf_kernel.db import create_engine
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_triggers.app import create_app, create_internal_app, drain_then_close
from oaf_triggers.clients import Clients, build_clients
from oaf_triggers.consumers import build_consumer
from oaf_triggers.consumers import serve as serve_consumer
from oaf_triggers.email.intake import IntakeLoop
from oaf_triggers.email.intake import serve as serve_intake
from oaf_triggers.email.listener import IntakeHandler, serve_smtp
from oaf_triggers.schedules.loop import ScheduleLoop
from oaf_triggers.schedules.loop import serve as serve_schedules
from oaf_triggers.settings import Settings
from oaf_triggers.watchers.loop import WatcherLoop
from oaf_triggers.watchers.loop import serve as serve_watchers
from oaf_triggers.webhooks.handler import WebhookHandler

logger = logging.getLogger("oaf_triggers")


async def _serve(settings: Settings) -> None:
    public_app = create_app(settings)
    public = uvicorn.Server(
        uvicorn.Config(public_app, host="0.0.0.0", port=settings.port, log_config=None)
    )
    internal = uvicorn.Server(
        uvicorn.Config(
            create_internal_app(settings),
            host="0.0.0.0",
            port=settings.internal_port,
            log_config=None,
        )
    )
    stopping = asyncio.Event()
    clients = build_clients(settings)
    # Each loop on its own login (oaf-triggers#24): the schedule and watcher loops on
    # ``oaf_triggers_worker``,
    # the consumer reading M2's outbox on ``oaf_worker`` (A76's grantee) and applying on
    # ``oaf_triggers_maintenance``. All three are required: a missing one stops the start.
    worker = create_engine(settings.worker_conninfo_url(), pool_pre_ping=True)
    firing = create_engine(settings.triggers_worker_conninfo_url(), pool_pre_ping=True)
    consumer, maint = build_consumer(settings, worker)
    engines = [worker, firing, maint]
    loops = [
        serve_schedules(
            ScheduleLoop(worker_engine=firing, orchestrator=clients.orchestrator),
            settings.schedule_poll_s,
            stopping,
        ),
        serve_watchers(
            WatcherLoop(
                worker_engine=firing,
                orchestrator=clients.orchestrator,
                egress=clients.egress,
                secrets=clients.secrets,
                connections=clients.watcher_connections,
            ),
            settings.watcher_poll_s,
            stopping,
        ),
        serve_consumer(consumer, settings.consumer_poll_s, stopping),
    ]

    async def listeners() -> None:
        try:
            await asyncio.gather(public.serve(), internal.serve())
        finally:
            stopping.set()

    # uvicorn installs its own signal handlers per server; this one also stops the loops.
    running = asyncio.get_running_loop()
    for name in (signal.SIGINT, signal.SIGTERM):
        running.add_signal_handler(name, _stop_all, stopping, public, internal)
    serving = asyncio.ensure_future(listeners())

    async def stop_accepting() -> None:
        """Both listeners stop taking requests and finish their own shutdown (which drains the
        public one's firings in its lifespan); bounded, so a stuck connection cannot hold it."""
        _stop_all(stopping, public, internal)
        await asyncio.wait({serving}, timeout=settings.webhook_drain_s)

    try:
        await asyncio.gather(serving, *loops)
    finally:
        await _shutdown(
            public_app.state.hooks,
            settings.webhook_drain_s,
            clients,
            engines,
            stop_accepting=stop_accepting,
        )


async def _shutdown(
    hooks: WebhookHandler | None,
    drain_s: float,
    clients: Clients,
    engines: Sequence[AsyncEngine],
    *,
    stop_accepting: Callable[[], Awaitable[None]] | None = None,
) -> None:
    """Stop accepting, drain the webhook firings (bounded), and only then close the clients and
    the engines.

    On a clean stop the listeners have already stopped and the public one's lifespan has drained
    by the time ``gather`` returns, so each step here finds nothing left. They are here for the
    other way out -- a loop raising, which leaves ``gather`` while the listener is still serving --
    because ``asyncio.run`` cancels every task still pending when this coroutine returns, and a
    firing whose caller went away would be cut off mid-flight (oaf-triggers#65). **Accepting stops
    first** (review round 1): a drain that found nothing, then a request accepted a moment later,
    would close the clients under that request's firing. The drain and the close are one step a
    cancellation cannot reorder (``drain_then_close``).
    """
    if stop_accepting is not None:
        await stop_accepting()
    await drain_then_close(hooks, drain_s, clients, engines)


async def _serve_smtp(settings: Settings) -> None:
    """The SMTP listener and the intake loop until SIGINT or SIGTERM."""
    clients = build_clients(settings)
    firing = create_engine(settings.triggers_worker_conninfo_url(), pool_pre_ping=True)
    stopping = asyncio.Event()
    wake = asyncio.Event()
    running = asyncio.get_running_loop()
    for name in (signal.SIGINT, signal.SIGTERM):
        running.add_signal_handler(name, stopping.set)
    intake = IntakeLoop(
        worker_engine=firing, orchestrator=clients.orchestrator, files=clients.files
    )
    try:
        await asyncio.gather(
            serve_smtp(
                IntakeHandler(firing, wake),
                settings.smtp_host,
                settings.smtp_port,
                stopping,
                settings.smtp_hostname,
            ),
            serve_intake(intake, settings.intake_poll_s, stopping, wake),
        )
    finally:
        await clients.aclose()
        await firing.dispose()


def _stop_all(stopping: asyncio.Event, *servers: uvicorn.Server) -> None:
    stopping.set()
    for server in servers:
        server.should_exit = True


def main() -> None:
    if sys.argv[1:] == ["smtp"]:
        asyncio.run(_serve_smtp(Settings()))
        return
    if sys.argv[1:]:
        raise SystemExit("usage: oaf-triggers [smtp]")
    asyncio.run(_serve(Settings()))


if __name__ == "__main__":
    main()
