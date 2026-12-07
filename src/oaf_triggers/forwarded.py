# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Who is calling the trigger administration API (contract M11 section 3, P2-G5).

``oaf-api``'s gateway routes ``/v1/triggers…`` here as ruling R11 routes M9's paths: with the
gateway's own service token and the caller's credential hash forwarded (``OAF-On-Behalf-Of``). So
this door authenticates no person. It checks the service token names the gateway, scopes a
transaction to the forwarded hash, and reads **from the database** who that hash is.

**The actor comes from the database, never from the request.** ``scope_transaction`` refuses a
hash the database does not know for that tenant (dead, expired, foreign) with
``auth.unauthenticated``; ``oaf.current_subject()`` and ``oaf.current_credential_id()`` then name
the user or the API key inside that same transaction.

Only ``session`` and ``api_key`` are resolved. Section 3 also lists ``delegation`` (an installed
template's triggers, phase 5, oaf-triggers#8), which has no actor this module can name honestly
yet, so it is refused with ``auth.credential_kind_not_accepted`` like every other kind -- an actor
is written into every event and audit entry a change causes, and a guessed one is a wrong record
of a real action.
"""

import logging
from contextlib import ExitStack
from typing import cast, get_args

from fastapi import Request
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.db import scope_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id
from oaf_kernel.internal.http import internal_masking_filter
from oaf_kernel.internal.identity import (
    AUTHORIZATION,
    ON_BEHALF_OF,
    SOURCE,
    ServiceLookupError,
    check_sizes,
    parse_on_behalf_of,
    parse_service_token,
    parse_source,
    secrets_in,
    single,
    verify_service_token,
)
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

logger = logging.getLogger("oaf_triggers.forwarded")

#: The one caller this door admits (ruling R11): the gateway, as ``oaf.service_identities`` says.
GATEWAY_SERVICE = "api"

_KINDS: frozenset[str] = frozenset(get_args(CredentialKind))
_SUBJECT = text("SELECT oaf.current_subject()")
_CREDENTIAL_ID = text("SELECT oaf.current_credential_id()")

__all__ = ["GATEWAY_SERVICE", "gateway_context"]


async def gateway_context(request: Request, engine: AsyncEngine) -> TenantContext:
    """Verify the gateway, scope a transaction to the forwarded credential, resolve the caller.

    The transaction only resolves; the service opens its own, scoped to the same hash, which the
    database checks again. Every secret in the headers is held by the masking filter for the
    whole resolution, so nothing logged on the way can carry the value.
    """
    headers = request.headers
    with ExitStack() as held:
        for value in secrets_in(headers):
            held.enter_context(internal_masking_filter.hold(value))
        check_sizes(headers)
        token = parse_service_token(single(headers, AUTHORIZATION, authentication=True))
        try:
            service = await verify_service_token(engine, token)
        except ServiceLookupError as exc:
            logger.warning("service token lookup failed: %s", type(exc).__name__)
            raise ApiError("platform.unavailable", status=503) from None
        if service != GATEWAY_SERVICE:
            raise ApiError("auth.forbidden", status=403)
        behalf = single(headers, ON_BEHALF_OF)
        if behalf is None:
            # Every trigger operation acts for somebody in a tenant; none is installation scope.
            raise ApiError("auth.unauthenticated", status=401)
        credential_hash, tenant = parse_on_behalf_of(behalf)
        source = parse_source(single(headers, SOURCE))
        secret = SecretStr(credential_hash)
        async with scope_transaction(engine, secret, tenant) as (conn, raw_kind):
            if raw_kind not in _KINDS:
                raise ApiError("auth.credential_kind_not_accepted", status=403)
            kind = cast(CredentialKind, raw_kind)
            if kind == "session":
                subject = (await conn.execute(_SUBJECT)).scalar_one()
                if subject is None:
                    raise ApiError("auth.unauthenticated", status=401)
                actor = Actor(kind="user", id=from_uuid(subject, "usr"))
            elif kind == "api_key":
                credential = (await conn.execute(_CREDENTIAL_ID)).scalar_one()
                if credential is None:
                    raise ApiError("auth.unauthenticated", status=401)
                actor = Actor(kind="api_key", id=from_uuid(credential, "key"))
            else:
                raise ApiError("auth.credential_kind_not_accepted", status=403)
        return TenantContext(
            tenant_id=tenant,
            actor=actor,
            credential=kind,
            credential_hash=secret,
            source=source,
            request_id=new_id("req"),
        )
