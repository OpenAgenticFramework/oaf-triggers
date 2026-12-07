# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Inbound email administration (contract M11 sections 2 and 3, P4S-29): the operator's mail domain
(``getInboundEmailSettings``, ``updateInboundEmailSettings``), and the helpers an email trigger's
address and allowlist are made with.

**The operator check is the database's.** Contract section 3 names ``M01.require_operator``, which
the kernel declares no internal operation for, so this process cannot call it. The routes ask M01's
A46 ``oaf.current_credential_is_operator()`` instead, in a transaction scoped to the forwarded
credential (as oaf-orchestrator's operator run caps do), and refuse ``auth.forbidden`` for anything
but a live operator session; and the settings row's own trigger function (migration ``0011``)
refuses a write under any other credential, so a write that skipped this check is refused too.
The recent second factor is the gateway's to check before it forwards, as for every operator path.

**The domain**: lowercase DNS labels, at least two, at most 240 characters (so ``in.<domain>``
stays a valid host name); anything else is ``inbound_email.domain_invalid``. ``null`` turns inbound
email off. Each change is written to M13's installation audit after the commit (ruling R5).
"""

import asyncio
import logging
import re
import secrets
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Body, Request
from fastapi.exceptions import RequestValidationError
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m11_triggers import (
    INBOUND_EMAIL_LOCAL_PART_ALPHABET,
    INBOUND_EMAIL_LOCAL_PART_LENGTH,
    InboundEmailSettings,
)
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_triggers.forwarded import gateway_context
from oaf_triggers.ports import InstallationAudit

__all__ = [
    "ALLOWLIST_MAX",
    "InboundEmailSettingsService",
    "inbound_email_router",
    "new_local_part",
    "normalise_allowlist",
    "normalise_domain",
]

logger = logging.getLogger("oaf_triggers.admin")

#: Addresses in one sender allowlist (the column's ``CHECK``).
ALLOWLIST_MAX = 100

_DOMAIN = re.compile(
    r"(?=.{4,240}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]"
)
_ADDRESS = re.compile(r"[^@\s<>()\[\],;:\"\\]{1,64}@[a-z0-9.-]{1,253}")

_IS_OPERATOR = text("SELECT COALESCE(oaf.current_credential_is_operator(), false)")
_READ = text("SELECT mail_domain FROM m11_triggers.inbound_email_settings")
_WRITE = text(
    "UPDATE m11_triggers.inbound_email_settings SET mail_domain = :domain, updated_at = now()"
)

AUDIT_ATTEMPTS = 3
AUDIT_BACKOFF_S = (0.05, 0.2)


def new_local_part() -> str:
    """A fresh local part: 20 characters drawn from the lowercase base32 alphabet (100 bits)."""
    return "".join(
        secrets.choice(INBOUND_EMAIL_LOCAL_PART_ALPHABET)
        for _ in range(INBOUND_EMAIL_LOCAL_PART_LENGTH)
    )


def normalise_allowlist(entries: list[str] | None) -> list[str] | None:
    """The allowlist as stored: stripped, lowercased, without repeats, in order; ``None`` admits
    any sender. ``ValueError`` for an empty list, more than ``ALLOWLIST_MAX`` addresses, or an
    entry that is not one plain address."""
    if entries is None:
        return None
    found: list[str] = []
    for entry in entries:
        address = entry.strip().lower()
        if len(address) > 320 or not _ADDRESS.fullmatch(address):
            raise ValueError("not an address")
        if address not in found:
            found.append(address)
    if not found or len(found) > ALLOWLIST_MAX:
        raise ValueError("allowlist size")
    return found


def normalise_domain(domain: str | None) -> str | None:
    """The domain as stored, or ``inbound_email.domain_invalid``."""
    if domain is None:
        return None
    value = domain.strip().rstrip(".").lower()
    if not _DOMAIN.fullmatch(value):
        raise ApiError("inbound_email.domain_invalid", status=400)
    return value


class InboundEmailSettingsService:
    """``InboundEmailSettingsApi`` over Postgres, for the operator's forwarded session."""

    def __init__(self, *, engine: AsyncEngine, audit: InstallationAudit) -> None:
        self._engine = engine
        self._audit = audit

    async def _require_operator(self, ctx: TenantContext) -> None:
        if ctx.credential != "session":
            raise ApiError("auth.forbidden", status=403)
        async with scoped_transaction(self._engine, ctx) as conn:
            if not (await conn.execute(_IS_OPERATOR)).scalar_one():
                raise ApiError("auth.forbidden", status=403)

    async def get_inbound_email_settings(self, ctx: TenantContext) -> InboundEmailSettings:
        await self._require_operator(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            domain = (await conn.execute(_READ)).scalar_one_or_none()
        return InboundEmailSettings(mail_domain=domain)

    async def update_inbound_email_settings(
        self, ctx: TenantContext, settings: InboundEmailSettings
    ) -> InboundEmailSettings:
        await self._require_operator(ctx)
        domain = normalise_domain(settings.mail_domain)
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                before = (await conn.execute(_READ)).scalar_one_or_none()
                await conn.execute(_WRITE, {"domain": domain})
        except DBAPIError as exc:
            # The settings row's trigger refused a credential that is not the operator's.
            if getattr(exc.orig, "sqlstate", None) == "42501":
                raise ApiError("auth.forbidden", status=403) from None
            raise
        await self._record(ctx, before, domain)
        return InboundEmailSettings(mail_domain=domain)

    async def _record(self, ctx: TenantContext, before: str | None, after: str | None) -> None:
        entry = AuditEntry(
            scope="installation",
            tenant_id=None,
            actor=ctx.actor,
            source=ctx.source,
            action="inbound_email.settings_updated",
            target_kind="inbound_email_settings",
            target_id="installation",
            before={"mail_domain": before},
            after={"mail_domain": after},
            at=datetime.now(UTC),
            request_id=ctx.request_id,
        )
        key = f"m11.audit.inbound_email.{uuid.uuid4().hex}"
        for attempt in range(AUDIT_ATTEMPTS):
            try:
                await self._audit.record_installation_audit(entry, key)
                return
            except Exception as exc:  # noqa: BLE001 - retried, then reported; the change stands
                if attempt + 1 == AUDIT_ATTEMPTS:
                    logger.warning(
                        "oaf.audit.write_failed action=inbound_email.settings_updated error=%s",
                        type(exc).__name__,
                    )
                    return
                await asyncio.sleep(AUDIT_BACKOFF_S[attempt])


def inbound_email_router(*, engine: AsyncEngine, service: InboundEmailSettingsService) -> APIRouter:
    """``/v1/operator/inbound-email``: GET and PUT, for the operator alone."""
    router = APIRouter(prefix="/v1/operator/inbound-email")

    @router.get("", operation_id="getInboundEmailSettings")
    async def get_settings(request: Request) -> InboundEmailSettings:
        ctx = await gateway_context(request, engine)
        return await service.get_inbound_email_settings(ctx)

    @router.put("", operation_id="updateInboundEmailSettings")
    async def update_settings(
        request: Request, body: Annotated[dict[str, Any], Body()]
    ) -> InboundEmailSettings:
        try:
            settings = InboundEmailSettings.model_validate(body)
        except ValidationError as exc:
            errors = exc.errors(include_input=False, include_context=False)
            raise RequestValidationError(errors) from None
        ctx = await gateway_context(request, engine)
        return await service.update_inbound_email_settings(ctx, settings)

    return router
