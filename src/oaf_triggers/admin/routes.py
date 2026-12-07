# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The trigger administration API this process serves (contract M11 section 3, P2-G5).

``createTrigger``, ``listTriggers``, ``getTrigger``, ``updateTrigger``, ``deleteTrigger``,
``enableTrigger``, ``disableTrigger``, ``rotateTriggerSecret``, ``testTrigger`` and
``listTriggerFirings``, which ``oaf-api``'s gateway forwards here as ruling R11 forwards M9's.
``receiveWebhook`` is the next slice of oaf-triggers#1; the operator's inbound-email paths are
phase 4's.

**Every trigger id is scoped by the caller, never by the path.** ``gateway_context`` resolves the
forwarded credential, and the service scopes each transaction to it, so another tenant's trigger id
is ``trigger.not_found``, exactly as an id that was never issued.

**A secret is in a response body exactly twice in a trigger's life cycle**: the 201 of a webhook's
creation and the 200 of a rotation. ``TriggerSecretIssued`` holds it as a ``SecretStr``; it is
revealed only into the response body here, and never into a log, an error or another response.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Body, Path, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from oaf_kernel.contracts.m11_triggers import (
    Firing,
    TargetKind,
    Trigger,
    TriggerCreate,
    TriggerFilter,
    TriggerKind,
    TriggerUpdate,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import DEFAULT_LIMIT, MAX_LIMIT, Page, PageParams
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_triggers.admin.service import TriggerService
from oaf_triggers.forwarded import gateway_context

__all__ = ["TestBody", "trigger_router"]

_TRIGGER_ID = Path(pattern=r"^trg_[0-9a-f]{32}$")


class TestBody(BaseModel):
    """``testTrigger``'s body: the input the test firing's run receives. Omitted ("Run now",
    OpenAgenticFramework#614), the trigger's own sample: a feed's newest item, a schedule's
    current slot; a webhook, an email or a connector watcher answers ``trigger.input_required``."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    input: dict[str, Any] | None = None


_LIMITS = frozenset({"max_running", "max_starts_per_minute"})


def _parse[M: BaseModel](model: type[M], body: Any) -> M:
    """The body as ``model``; a limit outside its range is section 5's
    ``trigger.limit_out_of_range``, anything else the kernel's ``request.validation``."""
    try:
        return model.model_validate(body)
    except ValidationError as exc:
        errors = exc.errors(include_input=False, include_context=False)
        if any(e["loc"] and e["loc"][0] in _LIMITS for e in errors):
            raise ApiError("trigger.limit_out_of_range", status=400) from None
        raise RequestValidationError(errors) from None


def _secret_body(trigger: Trigger | None, secret: Any) -> dict[str, Any]:
    body: dict[str, Any] = {}
    if trigger is not None:
        body["trigger"] = trigger.model_dump(mode="json")
    if secret is not None:
        body["secret"] = secret.secret.get_secret_value()
    return body


def trigger_router(*, engine: AsyncEngine, service: TriggerService) -> APIRouter:
    """The ``/v1/triggers`` routes, each one call of the service for the forwarded caller."""
    router = APIRouter(prefix="/v1/triggers")

    @router.post("", status_code=201, operation_id="createTrigger")
    async def create_trigger(
        request: Request, body: Annotated[dict[str, Any], Body()]
    ) -> JSONResponse:
        req = _parse(TriggerCreate, body)
        ctx = await gateway_context(request, engine)
        trigger, issued = await service.create_trigger(ctx, req)
        return JSONResponse(_secret_body(trigger, issued), status_code=201)

    @router.get("", operation_id="listTriggers")
    async def list_triggers(
        request: Request,
        kind: TriggerKind | None = None,
        target_kind: TargetKind | None = None,
        target_id: str | None = None,
        limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
        cursor: str | None = None,
    ) -> Page[Trigger]:
        ctx = await gateway_context(request, engine)
        filters = TriggerFilter(kind=kind, target_kind=target_kind, target_id=target_id)
        return await service.list_triggers(ctx, filters, PageParams(limit=limit, cursor=cursor))

    @router.get("/{trigger_id}", operation_id="getTrigger")
    async def get_trigger(request: Request, trigger_id: Annotated[str, _TRIGGER_ID]) -> Trigger:
        ctx = await gateway_context(request, engine)
        return await service.get_trigger(ctx, trigger_id)

    @router.patch("/{trigger_id}", operation_id="updateTrigger")
    async def update_trigger(
        request: Request,
        trigger_id: Annotated[str, _TRIGGER_ID],
        body: Annotated[dict[str, Any], Body()],
    ) -> Trigger:
        update = _parse(TriggerUpdate, body)
        ctx = await gateway_context(request, engine)
        return await service.update_trigger(ctx, trigger_id, update)

    @router.delete("/{trigger_id}", status_code=204, operation_id="deleteTrigger")
    async def delete_trigger(request: Request, trigger_id: Annotated[str, _TRIGGER_ID]) -> Response:
        ctx = await gateway_context(request, engine)
        await service.delete_trigger(ctx, trigger_id)
        return Response(status_code=204)

    @router.post("/{trigger_id}/enable", operation_id="enableTrigger")
    async def enable_trigger(request: Request, trigger_id: Annotated[str, _TRIGGER_ID]) -> Trigger:
        ctx = await gateway_context(request, engine)
        return await service.set_trigger_enabled(ctx, trigger_id, True)

    @router.post("/{trigger_id}/disable", operation_id="disableTrigger")
    async def disable_trigger(request: Request, trigger_id: Annotated[str, _TRIGGER_ID]) -> Trigger:
        ctx = await gateway_context(request, engine)
        return await service.set_trigger_enabled(ctx, trigger_id, False)

    @router.post("/{trigger_id}/rotate-secret", operation_id="rotateTriggerSecret")
    async def rotate_secret(
        request: Request, trigger_id: Annotated[str, _TRIGGER_ID]
    ) -> JSONResponse:
        ctx = await gateway_context(request, engine)
        issued = await service.rotate_webhook_secret(ctx, trigger_id)
        return JSONResponse(_secret_body(None, issued))

    @router.post("/{trigger_id}/test", status_code=202, operation_id="testTrigger")
    async def test_trigger(
        request: Request,
        trigger_id: Annotated[str, _TRIGGER_ID],
        body: Annotated[TestBody, Body()] = TestBody(),  # noqa: B008 - frozen, never mutated
    ) -> JSONResponse:
        ctx = await gateway_context(request, engine)
        run_id = await service.fire_test(ctx, trigger_id, body.input)
        return JSONResponse({"run_id": run_id}, status_code=202)

    @router.get("/{trigger_id}/firings", operation_id="listTriggerFirings")
    async def list_firings(
        request: Request,
        trigger_id: Annotated[str, _TRIGGER_ID],
        limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
        cursor: str | None = None,
    ) -> Page[Firing]:
        ctx = await gateway_context(request, engine)
        page = PageParams(limit=limit, cursor=cursor)
        return await service.list_trigger_firings(ctx, trigger_id, page)

    return router
