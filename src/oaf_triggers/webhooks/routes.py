# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``POST /v1/hooks/{hook_token}`` (``receiveWebhook``, contract M11 section 3).

``oaf-api``'s gateway forwards ``/v1/hooks/…`` here and applies the per-client-address limit
(P2-G6); this route takes **no platform credential** and reads none. An ``Authorization`` or
``OAF-On-Behalf-Of`` header, a session cookie or a ``file_link`` bearer is ignored: the call is
authenticated by the trigger's signature or header key, or it is refused.

The order is the contract's, and it is the point (fix I12):

1. ``oaf.resolve_webhook_endpoint`` (A79) by the token: no live endpoint -> 404
   ``webhook.address_not_found``, one answer alike for an unknown token, a disabled or deleted
   trigger, a suspended tenant and a webhook whose secret was never issued, so the URL reveals
   nothing about a tenant.
2. The header key, or the signed call's timestamp and signature header, from the **headers**:
   missing, malformed, stale or wrong -> 401 ``webhook.unauthenticated``. A header-key call is
   decided here, before a byte of the body is read, so an unsigned 2 MiB body answers 401, not 413.
3. The body, read up to ``WEBHOOK_BODY_MAX_BYTES`` and no further: more -> 413
   ``webhook.payload_too_large``. A signature covers the body, so a signed call's MAC is checked by
   M3 only now -- still before the body is parsed.
4. A signed call without a delivery key -> 400 ``request.validation`` (see ``signature``); then
   the body is parsed as JSON (an object is the run's input; any other JSON value is wrapped as
   ``{"body": value}``; an empty body is ``{}``); not JSON -> 422 ``request.validation``.
5. ``WebhookHandler.fire``: the firing, the start and the answer.

A with-result answer is M9's response as it is: its status, its body and its allow-listed headers,
and no header of the handler's own. The body is sent as JSON, except a string body under a
``content-type`` that is not JSON, which is sent as that text (a ``text/plain`` reply must not
arrive in quotes); a 204 or 304 sends no body at all.

Nothing from the request is logged; a refusal's body is the code's catalogue message and nothing
of the call.
"""

import json
import logging
import time
from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from oaf_kernel.contracts.m11_triggers import ERROR_CODES, WEBHOOK_BODY_MAX_BYTES
from oaf_kernel.errors import ApiError, error_body, preferred_language, request_id_of

from oaf_triggers.clients import SigningUnavailable
from oaf_triggers.ports import WebhookSigning
from oaf_triggers.webhooks import signature
from oaf_triggers.webhooks.handler import RETRY_AFTER_S, Endpoint, Reply, WebhookHandler

__all__ = ["hook_router"]

logger = logging.getLogger("oaf_triggers.webhooks")

# The token shape A79 accepts; anything else is the same 404 without a database round trip.
_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


class _TooLarge(Exception):
    pass


_NO_BODY = frozenset({204, 304})


def _is_json(content_type: str) -> bool:
    media = content_type.split(";", 1)[0].strip().lower()
    return media == "application/json" or media.endswith("+json")


def _answer(reply: Reply) -> Response:
    """A with-result reply, or a 202: the body as JSON unless the reply says it is text."""
    headers = dict(reply.headers)
    if reply.status in _NO_BODY:
        return Response(status_code=reply.status, headers=headers)
    content_type = headers.get("content-type")
    if isinstance(reply.body, str) and content_type is not None and not _is_json(content_type):
        return Response(reply.body.encode(), status_code=reply.status, headers=headers)
    return JSONResponse(reply.body, status_code=reply.status, headers=headers)


def _respond(request: Request, reply: Reply) -> Response:
    if reply.code is None:
        return _answer(reply)
    headers = {} if reply.retry_after is None else {"Retry-After": str(reply.retry_after)}
    body = error_body(
        reply.code,
        language=preferred_language(request.headers.get("accept-language")),
        request_id=request_id_of(request),
        details={},
    )
    return JSONResponse(body, status_code=reply.status, headers=headers)


def _refusal(code: str, retry_after: int | None = None) -> Reply:
    status = ERROR_CODES.get(code) or 422
    return Reply.refused(code, status, retry_after)


async def _read_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > WEBHOOK_BODY_MAX_BYTES:
        raise _TooLarge
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > WEBHOOK_BODY_MAX_BYTES:
            raise _TooLarge
        chunks.append(chunk)
    return b"".join(chunks)


def _payload(raw: bytes) -> dict[str, Any] | None:
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else {"body": parsed}


def hook_router(
    *,
    handler: WebhookHandler,
    signing: WebhookSigning,
    clock: Callable[[], float] = time.time,
) -> APIRouter:
    """The one route; ``signing`` is M3's verifier, ``clock`` the replay window's now."""
    router = APIRouter(prefix="/v1/hooks")

    async def receive(request: Request, hook_token: str) -> Reply:
        endpoint: Endpoint | None = None
        if 43 <= len(hook_token) <= 128 and set(hook_token) <= _TOKEN_CHARS:
            endpoint = await handler.resolve(hook_token)
        if endpoint is None:
            return _refusal("webhook.address_not_found")

        headers = request.headers
        signed: signature.SignedCall | None = None
        try:
            if endpoint.auth_mode == "header_key" and endpoint.header_key_hash:
                signature.header_key_matches(headers, endpoint.header_key_hash)
            elif endpoint.auth_mode == "signature" and endpoint.secret_id:
                signed = signature.signed_call(headers, clock())
            else:
                return _refusal("webhook.address_not_found")
        except signature.Refused:
            return _refusal("webhook.unauthenticated")

        try:
            raw = await _read_body(request)
        except _TooLarge:
            return _refusal("webhook.payload_too_large")

        offered_keys = headers.getlist(signature.DELIVERY_KEY)
        if signed is not None:
            if len(offered_keys) > 1:
                return _refusal("webhook.unauthenticated")
            message = signed.message(offered_keys[0] if offered_keys else None, raw)
            assert endpoint.secret_id is not None
            try:
                good = await signing.verify_webhook_signature(
                    endpoint.secret_id, str(endpoint.id), "hmac-sha256", message, signed.signature
                )
            except SigningUnavailable:
                # Never accept a call that could not be checked; no firing exists yet.
                logger.error("oaf.webhook.signature_check_unavailable")
                return _refusal("webhook.unavailable", RETRY_AFTER_S)
            except ApiError as exc:
                if exc.code != "vault.secret_not_found":
                    logger.warning("signature check failed: %s", exc.code)
                    return _refusal("webhook.unavailable", RETRY_AFTER_S)
                good = False
            if not good:
                return _refusal("webhook.unauthenticated")

        try:
            key = signature.delivery_key(headers)
        except ValueError:
            return Reply.refused("request.validation", 400)
        if signed is not None and key is None:
            # A signed call must carry its delivery key: the signature covers it, so a captured
            # call replayed inside the window is the same firing. Asked only once the call is
            # authenticated, so the answer says nothing to a caller without the secret.
            return Reply.refused("request.validation", 400)
        payload = _payload(raw)
        if payload is None:
            return _refusal("request.validation")
        return await handler.fire(endpoint, key, payload, request_id_of(request))

    @router.post("/{hook_token}", operation_id="receiveWebhook")
    async def receive_webhook(request: Request, hook_token: str) -> Response:
        return _respond(request, await receive(request, hook_token))

    return router
