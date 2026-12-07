# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's tenancy lifecycle consumer (contract M11 section 4 *Consumed*; the event-consumer rule).

M2 writes ``tenancy.tenant.suspended``, ``reactivated``, ``deleted`` and ``restored`` to its outbox
in the transaction of the change. M11 applies them as **installation maintenance**, because a
suspended or deleted tenant's credentials are refused, so no tenant credential could:

1. **Read** M2's outbox through M2's own reader, ``m02_tenancy.read_outbox(bigint, int)`` (A76), as
   the worker login, which holds ``EXECUTE`` on it. A76 returns event ids, types and the
   transaction cursor of whole finished transactions, never a payload or a tenant.
2. **Apply** each lifecycle event through M11's own ``m11_triggers.on_tenant_lifecycle(uuid)``
   (A89, migration ``0005``), as the maintenance login, the one login A89's body accepts. A89 takes
   the tenant from M2's row through A78, never from here, and acts only while the tenant is still
   in the state the event names: suspended or deleted turns every enabled trigger off with
   ``disabled_by_suspension``; reactivated turns exactly those back on; restored clears the flag
   and turns nothing on. This process only passes an event id M2's reader handed it.

**Exactly once, across restarts.** The cursor is a row, ``m11_triggers.lifecycle_cursor``. Each
whole outbox transaction is applied, and the cursor moved past it, in **one** maintenance
transaction: a crash before the commit applies nothing and moves nothing, and a crash after it
leaves nothing to replay. **Two consumers at once are safe**: the apply transaction locks the
cursor row and checks it still holds the value this poll read; if another consumer moved it,
nothing is applied and the poll ends. **A failure stops the poll, not the process**: the event is
offered again at the next poll, never skipped. The tenant's triggers stop at once regardless,
because every firing definer refuses a tenant that is not ``active`` before this has run.

The same shape as oaf-orchestrator's consumer (``oaf_orchestrator.consumers``). Like M9's since
oaf-api#406, M11's applies as its own login, ``oaf_triggers_maintenance`` (oaf-triggers#24), whose
password file bootstrap writes (``OAF_MAINT_DATABASE_PASSWORD_FILE``); A89 refuses every other
session user, ``oaf_maint`` included.
"""

import asyncio
import logging
import uuid
from collections.abc import Sequence
from dataclasses import dataclass

from oaf_kernel.db import create_engine, maintenance_transaction, no_tenant_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_triggers.settings import Settings

logger = logging.getLogger("oaf_triggers.consumers")

__all__ = ["LIFECYCLE_TYPES", "TenancyLifecycleConsumer", "build_consumer", "serve"]

#: The four types M2 section 4 names for the lifecycle read path; A78 refuses every other type.
LIFECYCLE_TYPES = frozenset(
    {
        "tenancy.tenant.suspended",
        "tenancy.tenant.reactivated",
        "tenancy.tenant.deleted",
        "tenancy.tenant.restored",
    }
)

_READ = text(
    "SELECT xact, event_id, event_type FROM m02_tenancy.read_outbox(:after, :n) ORDER BY xact, seq"
)
_CURSOR = text("SELECT xact FROM m11_triggers.lifecycle_cursor")
_CURSOR_LOCKED = text("SELECT xact FROM m11_triggers.lifecycle_cursor FOR UPDATE")
_MOVE = text("UPDATE m11_triggers.lifecycle_cursor SET xact = :xact")
_APPLY = text("SELECT m11_triggers.on_tenant_lifecycle(CAST(:event AS uuid))")


@dataclass(frozen=True)
class _Event:
    xact: int
    event_id: uuid.UUID
    event_type: str


class TenancyLifecycleConsumer:
    """One poll at a time: read M2's outbox after the stored cursor, apply, move the cursor.

    ``reader`` is the worker login (A76's grantee), ``maint`` the maintenance login (A89's grantee
    and the cursor's only reader).
    """

    def __init__(self, reader: AsyncEngine, maint: AsyncEngine, *, limit: int = 500) -> None:
        self._reader = reader
        self._maint = maint
        self._limit = limit

    async def poll_once(self) -> int:
        """Apply what is new; the number of lifecycle events applied."""
        async with maintenance_transaction(self._maint) as conn:
            cursor = int((await conn.execute(_CURSOR)).scalar_one())
        async with no_tenant_transaction(self._reader) as conn:
            rows = (await conn.execute(_READ, {"after": cursor, "n": self._limit})).all()
        events = [_Event(int(r.xact), r.event_id, str(r.event_type)) for r in rows]
        applied = 0
        for xact, group in _by_transaction(events):
            async with maintenance_transaction(self._maint) as conn:
                held = int((await conn.execute(_CURSOR_LOCKED)).scalar_one())
                if held != cursor:
                    return applied  # another consumer moved it: what follows is its to apply
                for event in group:
                    if event.event_type in LIFECYCLE_TYPES:
                        await conn.execute(_APPLY, {"event": str(event.event_id)})
                        applied += 1
                await conn.execute(_MOVE, {"xact": xact})
            cursor = xact
        return applied


def build_consumer(
    settings: Settings, reader: AsyncEngine
) -> tuple[TenancyLifecycleConsumer, AsyncEngine]:
    """The consumer as the service runs it: ``reader`` (the worker login) reads M2's outbox, and
    the apply half is ``OAF_MAINT_DATABASE_*``'s login, ``oaf_triggers_maintenance`` by default.
    ``SettingError`` when that login's password file is not set or names ``oaf_maint``. Returns
    the consumer and the engine it opened, for the caller to dispose."""
    maint = create_engine(settings.maint_conninfo_url(), pool_pre_ping=True)
    return TenancyLifecycleConsumer(reader, maint), maint


def _by_transaction(events: Sequence[_Event]) -> list[tuple[int, list[_Event]]]:
    """The events grouped by outbox transaction, in the reader's order (A76 keeps each whole)."""
    groups: list[tuple[int, list[_Event]]] = []
    for event in events:
        if groups and groups[-1][0] == event.xact:
            groups[-1][1].append(event)
        else:
            groups.append((event.xact, [event]))
    return groups


async def serve(consumer: TenancyLifecycleConsumer, poll_s: float, stopping: asyncio.Event) -> None:
    """Poll until asked to stop; one failed poll never ends the loop."""
    while not stopping.is_set():
        try:
            await consumer.poll_once()
        except Exception as exc:  # noqa: BLE001 - logged by type; the event is offered again
            logger.error("tenancy lifecycle poll failed: %s", type(exc).__name__)
        try:
            await asyncio.wait_for(stopping.wait(), timeout=poll_s)
        except TimeoutError:
            continue
