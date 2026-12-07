# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Shutdown drains the webhook firings before it closes what they use (oaf-triggers#65).

A firing outlives its caller (``WebhookHandler.fire`` shields it), so at shutdown the firings still
running are the ones no request is waiting for. These tests hold a firing open, stop the listener,
and read the order things happened in: the firing ends, and only then are the clients closed and
the engines disposed. No database: the firing's own steps are replaced by one that waits on an
event, and the clients and engines by objects that record when they are closed.
"""

import asyncio
import logging
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI

import oaf_triggers.app as app_module
from oaf_triggers import __main__ as main_module
from oaf_triggers.app import create_app
from oaf_triggers.settings import Settings
from oaf_triggers.webhooks.handler import Endpoint, Reply, WebhookHandler


class Recorder:
    """The order of what happened, and how many firings were running at each close."""

    def __init__(self) -> None:
        self.events: list[str] = []
        self.handler: WebhookHandler | None = None

    def running(self) -> int:
        return self.handler.running if self.handler is not None else -1


class FakeEngine:
    def __init__(self, recorder: Recorder, name: str) -> None:
        self.recorder = recorder
        self.name = name

    async def dispose(self) -> None:
        self.recorder.events.append(f"dispose {self.name} running={self.recorder.running()}")


class FakeClients:
    """Every client attribute ``create_app`` reads, and an ``aclose`` that is recorded."""

    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder

    def __getattr__(self, name: str) -> object:
        return object()

    async def aclose(self) -> None:
        self.recorder.events.append(f"clients closed running={self.recorder.running()}")


class Blocking:
    """Stands in for ``WebhookHandler._fire``: records entry, waits for ``release``."""

    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def __call__(self, *_args: Any) -> Reply:
        self.entered.set()
        await self.release.wait()
        self.recorder.events.append("firing finished")
        return Reply.accepted("run_x")


ENDPOINT = Endpoint(
    id="00000000-0000-0000-0000-000000000001",  # type: ignore[arg-type]
    auth_mode="header_key",
    header_key_hash=None,
    secret_id=None,
    response_mode="async",
    timeout_s=None,
)


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    worker = tmp_path / "worker.password"
    worker.write_text("not-a-real-password\n")
    return Settings(
        database_url="postgresql://oaf_app@db.invalid/oaf",  # type: ignore[arg-type]
        worker_database_password_file=worker,
        webhook_drain_s=5.0,
    )


@pytest.fixture
def built_app(
    monkeypatch: pytest.MonkeyPatch, recorder: Recorder, settings: Settings
) -> tuple[FastAPI, Blocking]:
    """``create_app(settings)`` as production builds it, with recording clients and engines."""
    names = iter(["listener", "worker"])
    monkeypatch.setattr(
        app_module, "create_engine", lambda *_a, **_k: FakeEngine(recorder, next(names))
    )
    monkeypatch.setattr(app_module, "build_clients", lambda _s: FakeClients(recorder))
    app = create_app(settings)
    handler = app.state.hooks
    assert isinstance(handler, WebhookHandler)
    recorder.handler = handler
    blocking = Blocking(recorder)
    monkeypatch.setattr(handler, "_fire", blocking)
    return app, blocking


async def _abandoned_firing(handler: WebhookHandler, blocking: Blocking) -> None:
    """Start a firing and let its caller go away, as a disconnected client does."""
    caller = asyncio.ensure_future(handler.fire(ENDPOINT, "k-1", {}, "req-1"))
    await asyncio.wait_for(blocking.entered.wait(), 5)
    caller.cancel()
    with pytest.raises(asyncio.CancelledError):
        await caller
    assert handler.running == 1  # the shield kept the firing alive without its caller


@pytest.fixture
async def started(built_app: tuple[FastAPI, Blocking]) -> AsyncIterator[tuple[FastAPI, Blocking]]:
    app, blocking = built_app
    yield app, blocking
    blocking.release.set()  # never leave a firing waiting past the test
    await app.state.hooks.drain(5)


async def _stop(app: FastAPI) -> asyncio.Future[None]:
    """Enter the listener's lifespan and leave it at once, in a task: the shutdown path."""

    async def run() -> None:
        async with app.router.lifespan_context(app):
            pass

    return asyncio.ensure_future(run())


async def test_shutdown_waits_for_a_firing_before_closing_its_clients_and_engines(
    started: tuple[FastAPI, Blocking], recorder: Recorder
) -> None:
    app, blocking = started
    await _abandoned_firing(app.state.hooks, blocking)

    stopping = await _stop(app)
    await asyncio.sleep(0.3)
    assert not stopping.done()
    assert recorder.events == []  # nothing closed while the firing still runs

    blocking.release.set()
    await asyncio.wait_for(stopping, 5)
    assert recorder.events == [
        "firing finished",
        "clients closed running=0",
        "dispose listener running=0",
        "dispose worker running=0",
    ]


async def test_a_firing_that_never_ends_holds_shutdown_only_for_the_bound(
    monkeypatch: pytest.MonkeyPatch,
    recorder: Recorder,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The bound is the setting ``create_app`` was built with, so production's is pinned too."""
    settings.webhook_drain_s = 0.2
    names = iter(["listener", "worker"])
    monkeypatch.setattr(
        app_module, "create_engine", lambda *_a, **_k: FakeEngine(recorder, next(names))
    )
    monkeypatch.setattr(app_module, "build_clients", lambda _s: FakeClients(recorder))
    app = create_app(settings)
    handler = app.state.hooks
    recorder.handler = handler
    blocking = Blocking(recorder)
    monkeypatch.setattr(handler, "_fire", blocking)
    await _abandoned_firing(handler, blocking)
    caplog.set_level(logging.WARNING, logger="oaf_triggers.webhooks")
    try:
        stopping = await _stop(app)
        await asyncio.wait_for(stopping, 3)  # well short of a firing that never ends

        assert recorder.events == [
            "clients closed running=1",
            "dispose listener running=1",
            "dispose worker running=1",
        ]
        assert "webhook drain bound of 0.2s expired with 1 firing(s) still running" in caplog.text
        assert handler.running == 1  # the bound gave up waiting; it did not cancel
    finally:
        blocking.release.set()
        await handler.drain()


async def test_draining_twice_waits_one_bound_not_two(recorder: Recorder) -> None:
    """The lifespan drains, then ``__main__`` does: together they wait one bound."""
    handler = WebhookHandler(
        engine=object(),  # type: ignore[arg-type]
        worker_engine=object(),  # type: ignore[arg-type]
        orchestrator=object(),  # type: ignore[arg-type]
    )
    recorder.handler = handler
    blocking = Blocking(recorder)
    handler._fire = blocking  # type: ignore[method-assign]
    await _abandoned_firing(handler, blocking)
    loop = asyncio.get_running_loop()
    began = loop.time()
    assert await handler.drain(0.4) is False
    assert await handler.drain(0.4) is False
    assert loop.time() - began < 0.7
    blocking.release.set()
    assert await handler.drain() is True


async def test_engines_a_caller_passed_are_left_to_the_caller(
    monkeypatch: pytest.MonkeyPatch, recorder: Recorder, settings: Settings
) -> None:
    monkeypatch.setattr(app_module, "build_clients", lambda _s: FakeClients(recorder))
    monkeypatch.setattr(
        app_module, "create_engine", lambda *_a, **_k: FakeEngine(recorder, "worker")
    )
    passed = FakeEngine(recorder, "passed")
    app = create_app(settings, engine=passed)  # type: ignore[arg-type]
    recorder.handler = app.state.hooks
    stopping = await _stop(app)
    await asyncio.wait_for(stopping, 5)
    assert recorder.events == ["clients closed running=0", "dispose worker running=0"]


async def test_the_process_shutdown_drains_before_it_closes(recorder: Recorder) -> None:
    """``__main__``'s own teardown, for the way out that leaves before the listener's lifespan."""
    handler = WebhookHandler(
        engine=FakeEngine(recorder, "listener"),  # type: ignore[arg-type]
        worker_engine=FakeEngine(recorder, "worker"),  # type: ignore[arg-type]
        orchestrator=object(),  # type: ignore[arg-type]
    )
    recorder.handler = handler
    blocking = Blocking(recorder)
    handler._fire = blocking  # type: ignore[method-assign]
    await _abandoned_firing(handler, blocking)

    closing = asyncio.ensure_future(
        main_module._shutdown(
            handler,
            5.0,
            FakeClients(recorder),  # type: ignore[arg-type]
            [FakeEngine(recorder, "loop")],  # type: ignore[list-item]
        )
    )
    await asyncio.sleep(0.3)
    assert recorder.events == []
    blocking.release.set()
    await asyncio.wait_for(closing, 5)
    assert recorder.events == [
        "firing finished",
        "clients closed running=0",
        "dispose loop running=0",
    ]


async def test_a_cancelled_drain_does_not_cancel_the_firings(recorder: Recorder) -> None:
    handler = WebhookHandler(
        engine=object(),  # type: ignore[arg-type]
        worker_engine=object(),  # type: ignore[arg-type]
        orchestrator=object(),  # type: ignore[arg-type]
    )
    recorder.handler = handler
    blocking = Blocking(recorder)
    handler._fire = blocking  # type: ignore[method-assign]
    await _abandoned_firing(handler, blocking)

    draining = asyncio.ensure_future(handler.drain())
    await asyncio.sleep(0.1)
    draining.cancel()
    with pytest.raises(asyncio.CancelledError):
        await draining
    assert handler.running == 1

    blocking.release.set()
    assert await asyncio.wait_for(handler.drain(1), 5) is True
    assert recorder.events == ["firing finished"]


async def test_a_cancelled_shutdown_still_closes_only_after_the_firings_end(
    started: tuple[FastAPI, Blocking], recorder: Recorder
) -> None:
    """Review round 1: the lifespan's task cancelled while it waits on the drain (a second signal,
    the event loop winding down) must not close the clients under a firing still running. The drain
    and the close run as one shielded step, so the order holds whatever happens to the caller."""
    app, blocking = started
    await _abandoned_firing(app.state.hooks, blocking)

    stopping = await _stop(app)
    await asyncio.sleep(0.2)
    stopping.cancel()
    await asyncio.sleep(0.2)
    assert recorder.events == [], "the clients or engines were closed under a running firing"

    blocking.release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stopping, 5)
    assert recorder.events == [
        "firing finished",
        "clients closed running=0",
        "dispose listener running=0",
        "dispose worker running=0",
    ]


async def test_the_process_shutdown_stops_accepting_before_it_drains(recorder: Recorder) -> None:
    """Review round 1: on the way out where a loop raised, the listener is still accepting. A drain
    that found nothing, followed by a request accepted a moment later, would close the clients under
    that request's firing. So the listener stops accepting first, then the drain runs: a firing that
    started while the listener was still stopping is waited for."""
    handler = WebhookHandler(
        engine=FakeEngine(recorder, "listener"),  # type: ignore[arg-type]
        worker_engine=FakeEngine(recorder, "worker"),  # type: ignore[arg-type]
        orchestrator=object(),  # type: ignore[arg-type]
    )
    recorder.handler = handler
    blocking = Blocking(recorder)
    handler._fire = blocking  # type: ignore[method-assign]
    late: list[asyncio.Future[Reply]] = []

    async def stop_accepting() -> None:
        # The last request the listener accepted before it stopped: its firing starts now.
        late.append(asyncio.ensure_future(handler.fire(ENDPOINT, "k-late", {}, "req-late")))
        await asyncio.wait_for(blocking.entered.wait(), 5)
        recorder.events.append("stopped accepting")

    closing = asyncio.ensure_future(
        main_module._shutdown(
            handler,
            5.0,
            FakeClients(recorder),  # type: ignore[arg-type]
            [FakeEngine(recorder, "loop")],  # type: ignore[list-item]
            stop_accepting=stop_accepting,
        )
    )
    await asyncio.sleep(0.3)
    assert recorder.events == ["stopped accepting"]
    blocking.release.set()
    await asyncio.wait_for(closing, 5)
    assert recorder.events == [
        "stopped accepting",
        "firing finished",
        "clients closed running=0",
        "dispose loop running=0",
    ]
    await late[0]
