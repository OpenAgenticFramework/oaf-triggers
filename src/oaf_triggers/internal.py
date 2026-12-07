# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's internal listener (ADR 0020): ``TriggersInternalV1`` on ``/internal/m11/v1/…``.

Two operations. ``sample_watcher`` (OpenAgenticFramework#612) is M08's test run taking a watcher
node's newest item, under the person's credential or the assistant's run.
``set_triggers_enabled_for``: M6 and M8 in ``oaf-api`` call it after an agent's or a workflow's
publish, stop or delete commits (oaf-triggers#30, #5), under the
publisher's own credential, forwarded
as ``OAF-On-Behalf-Of``. The kernel adapter checks the service token names a declared caller
(``api``), that the forwarded credential's kind is one the operation admits, and scopes a
transaction to it; ``internal_context`` then reads **from the database** who that credential is.

Every kind the declaration admits is resolved, as M01's own resolver names it: ``session`` (the
user), ``api_key`` (the key), ``run`` (the run, for an assistant's publish on someone's behalf,
R20) and ``delegation`` (the ``publisher``, the minting caller's subject that every
``oaf.mint_delegation*`` records). Refusing a kind the contract admits would let a delegated stop
or delete leave the agent's triggers on. Any other kind is refused before this runs by the
adapter's kind check, and again here.
"""

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m11_triggers import (
    SampleWatcherRequest,
    SetTriggersEnabledForRequest,
    SetTriggersEnabledForResponse,
    TriggerSample,
)
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id
from oaf_kernel.internal import ForwardedCall
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from oaf_triggers.admin.service import TriggerService

__all__ = ["TriggersInternal", "internal_context"]

_SUBJECT = text("SELECT oaf.current_subject()")
# The user a ``run`` credential acts for (oaf-api's ``m01_identity/0048``), NULL when it acts for
# nobody: M01's source table names that user as the actor of the meta assistant's run, and M13
# refuses an audit entry naming any other (OpenAgenticFramework#627).
_ON_BEHALF_OF = text("SELECT oaf.current_run_on_behalf_of()")
_CREDENTIAL_ID = text("SELECT oaf.current_credential_id()")


async def internal_context(conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
    """The ``TenantContext`` of a forwarded credential, read inside the adapter's scoped
    transaction. The hash is carried in the context only, as a ``SecretStr``."""
    if forwarded.kind in ("session", "run", "delegation"):
        subject = (await conn.execute(_SUBJECT)).scalar_one()
        if subject is None:
            raise ApiError("auth.unauthenticated", status=401)
        if forwarded.kind == "session":
            actor = Actor(kind="user", id=from_uuid(subject, "usr"))
        elif forwarded.kind == "run":
            # M01's resolver: a run acting for a user is that user, else the run itself.
            on_behalf_of = (await conn.execute(_ON_BEHALF_OF)).scalar()
            actor = (
                Actor(kind="user", id=on_behalf_of)
                if isinstance(on_behalf_of, str) and on_behalf_of
                else Actor(kind="run", id=from_uuid(subject, "run"))
            )
        else:  # M01's resolver: a delegation acts as its publisher (resolver._actor_and_source)
            actor = Actor(kind="publisher", id=from_uuid(subject, "usr"))
    elif forwarded.kind == "api_key":
        credential = (await conn.execute(_CREDENTIAL_ID)).scalar_one()
        if credential is None:
            raise ApiError("auth.unauthenticated", status=401)
        actor = Actor(kind="api_key", id=from_uuid(credential, "key"))
    else:
        raise ApiError("auth.credential_kind_not_accepted", status=403)
    return TenantContext(
        tenant_id=forwarded.tenant_id,
        actor=actor,
        credential=forwarded.kind,
        credential_hash=forwarded.credential_hash,
        source=forwarded.source,
        request_id=new_id("req"),
    )


class TriggersInternal:
    """``TriggersInternalV1`` over the trigger service. The context is the one the adapter bound
    for this call; the service applies every rule of the in-process operation unchanged."""

    def __init__(self, service: TriggerService) -> None:
        self._service = service

    async def set_triggers_enabled_for(
        self, request: SetTriggersEnabledForRequest
    ) -> SetTriggersEnabledForResponse:
        ctx = current_tenant_context.get()
        if ctx is None:  # the adapter always binds one; refuse rather than act for nobody
            raise ApiError("auth.unauthenticated", status=401)
        on = await self._service.set_triggers_enabled_for(
            ctx, request.target, request.enabled, operation_id=request.operation_id
        )
        return SetTriggersEnabledForResponse(on=on)

    async def sample_watcher(self, request: SampleWatcherRequest) -> TriggerSample:
        """A watcher's newest item for M08's test run (OpenAgenticFramework#612): nothing fired,
        started or marked seen."""
        ctx = current_tenant_context.get()
        if ctx is None:
            raise ApiError("auth.unauthenticated", status=401)
        return await self._service.sample_watcher(ctx, request.spec)
