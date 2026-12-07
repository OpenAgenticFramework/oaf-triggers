# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Workflow target checks, the publish plan and M08's client, without a database (#5)."""

import uuid
from typing import Any

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m08_workflows import (
    CurrentPublishedRequest,
    CurrentPublishedResponse,
    TriggerNodeSpec,
    TriggerNodesRequest,
    TriggerNodesResponse,
    WorkflowVersionRef,
)
from oaf_kernel.contracts.m11_triggers import ScheduleSpec, TriggerTarget, WebhookSpec
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_triggers.clients import WorkflowsClient
from oaf_triggers.workflows import (
    Existing,
    newer_published,
    plan_publish,
    read_trigger_nodes,
    require_published,
    require_runnable,
)

WF = new_id("wf")


def _ctx() -> TenantContext:
    return TenantContext(
        tenant_id=new_id("ten"),
        actor=Actor(kind="user", id=new_id("usr")),
        credential="session",
        credential_hash=SecretStr("b" * 64),
        source="ui",
        request_id=new_id("req"),
    )


def _target(version: int = 1) -> TriggerTarget:
    return TriggerTarget(kind="workflow", id=WF, version=version)


class _M08:
    def __init__(
        self,
        live: WorkflowVersionRef | BaseException,
        nodes: list[TriggerNodeSpec] | BaseException | None = None,
    ) -> None:
        self.live, self.nodes = live, nodes
        self.operations: list[str | None] = []

    async def current_published(
        self, ctx: TenantContext, workflow_id: str, *, operation_id: str | None = None
    ) -> WorkflowVersionRef:
        self.operations.append(operation_id)
        if isinstance(self.live, BaseException):
            raise self.live
        return self.live

    async def trigger_nodes(
        self, ctx: TenantContext, ref: WorkflowVersionRef, *, operation_id: str | None = None
    ) -> list[TriggerNodeSpec]:
        self.operations.append(operation_id)
        if isinstance(self.nodes, BaseException):
            raise self.nodes
        return list(self.nodes or [])


@pytest.mark.parametrize(
    "answer",
    [
        ApiError("workflow.not_published", status=409),
        ApiError("workflow.not_found", status=404),
        WorkflowVersionRef(workflow_id=WF, version=2),
        WorkflowVersionRef(workflow_id=new_id("wf"), version=1),
    ],
    ids=["draft-or-stopped", "unknown", "other-version", "other-workflow"],
)
async def test_anything_but_the_live_version_is_not_published(
    answer: WorkflowVersionRef | ApiError,
) -> None:
    with pytest.raises(ApiError) as refused:
        await require_published(_M08(answer), _ctx(), _target())
    assert (refused.value.code, refused.value.status) == ("trigger.target_not_published", 409)


async def test_no_m08_refuses_and_other_failures_are_not_hidden() -> None:
    with pytest.raises(ApiError) as refused:
        await require_published(None, _ctx(), _target())
    assert refused.value.code == "trigger.target_not_published"
    with pytest.raises(ApiError) as failed:
        await require_published(
            _M08(ApiError("platform.unavailable", status=503)), _ctx(), _target()
        )
    assert failed.value.code == "platform.unavailable"
    await require_published(_M08(WorkflowVersionRef(workflow_id=WF, version=1)), _ctx(), _target())


@pytest.mark.parametrize(
    "failure",
    [ApiError("platform.unavailable", status=503), TimeoutError(), ConnectionError(), ValueError()],
    ids=["refusal", "timeout", "transport", "malformed"],
)
async def test_a_stop_applies_when_the_live_version_cannot_be_read(failure: Exception) -> None:
    assert await newer_published(_M08(failure), _ctx(), _target()) is False
    assert await newer_published(None, _ctx(), _target()) is False


async def test_only_a_definite_newer_version_skips_a_stop() -> None:
    target = _target(2)
    assert await newer_published(
        _M08(WorkflowVersionRef(workflow_id=WF, version=3)), _ctx(), target
    )
    for same_or_older in (2, 1):
        live = WorkflowVersionRef(workflow_id=WF, version=same_or_older)
        assert not await newer_published(_M08(live), _ctx(), target)
    other = WorkflowVersionRef(workflow_id=new_id("wf"), version=9)
    assert not await newer_published(_M08(other), _ctx(), target)


class _M01:
    def __init__(self, refusal: ApiError | None) -> None:
        self.refusal = refusal
        self.asked: list[tuple[str, str, str]] = []

    async def authorize(self, ctx: TenantContext, action: str, target: Any = None) -> None:
        self.asked.append((action, target.ref.kind, target.ref.id))
        if self.refusal is not None:
            raise self.refusal


@pytest.mark.parametrize(
    "refusal",
    [ApiError("auth.forbidden", status=403), ApiError("workflow.not_found", status=404)],
)
async def test_not_allowed_is_the_same_answer_as_not_there(refusal: ApiError) -> None:
    m01 = _M01(refusal)
    with pytest.raises(ApiError) as refused:
        await require_runnable(m01, _ctx(), _target())
    assert (refused.value.code, refused.value.status) == ("trigger.target_not_published", 409)
    assert m01.asked == [("workflow.publish", "workflow", WF)]
    # A check that could not be made is passed on, never a pass.
    with pytest.raises(ApiError) as failed:
        await require_runnable(
            _M01(ApiError("platform.unavailable", status=503)), _ctx(), _target()
        )
    assert failed.value.code == "platform.unavailable"


async def test_trigger_nodes_of_a_missing_version_or_with_a_repeated_id_are_refused() -> None:
    gone = _M08(
        WorkflowVersionRef(workflow_id=WF, version=1),
        ApiError("workflow.version_not_found", status=404),
    )
    with pytest.raises(ApiError) as refused:
        await read_trigger_nodes(gone, _ctx(), _target())
    assert refused.value.code == "trigger.target_not_published"
    twice = [_hook("a"), _hook("a")]
    with pytest.raises(ApiError) as refused:
        await read_trigger_nodes(
            _M08(WorkflowVersionRef(workflow_id=WF, version=1), twice), _ctx(), _target()
        )
    assert refused.value.code == "request.validation"
    with pytest.raises(ApiError):
        await read_trigger_nodes(None, _ctx(), _target())


def _hook(node_id: str) -> TriggerNodeSpec:
    return TriggerNodeSpec(node_id=node_id, kind="webhook", spec=WebhookSpec())


def _slot(node_id: str) -> TriggerNodeSpec:
    spec = ScheduleSpec(time_zone="UTC", every_minutes=5)
    return TriggerNodeSpec(node_id=node_id, kind="schedule", spec=spec)


def _row(node: str | None, kind: str = "webhook") -> Existing:
    return Existing(
        id=uuid.uuid4(),
        kind=kind,
        source_node_id=node,
        enabled=True,
        disabled_by_suspension=False,
        target_version=1,
        spec={},
    )


def test_the_plan_matches_nodes_to_triggers_by_node_id_and_kind() -> None:
    kept, gone, swapped, manual = _row("hook"), _row("gone"), _row("swap"), _row(None)
    plan = plan_publish([kept, gone, swapped, manual], [_hook("hook"), _slot("swap"), _hook("new")])
    assert [(r, n.node_id if n else None) for r, n in plan.keep] == [
        (kept, "hook"),
        (manual, None),
    ]
    assert plan.drop == [gone, swapped]
    assert [n.node_id for n in plan.create] == ["swap", "new"]


def test_a_node_held_by_two_triggers_keeps_the_first_and_turns_the_other_off() -> None:
    first, second = _row("hook"), _row("hook")
    plan = plan_publish([first, second], [_hook("hook")])
    assert [r for r, _ in plan.keep] == [first]
    assert plan.drop == [second] and plan.create == []


def test_an_empty_version_turns_every_node_trigger_off() -> None:
    a, b = _row("a"), _row("b", "schedule")
    plan = plan_publish([a, b], [])
    assert plan.drop == [a, b] and plan.keep == [] and plan.create == []


async def test_the_workflows_client_forwards_the_callers_credential() -> None:
    seen: list[tuple[object, str | None]] = []
    nodes = [_hook("hook")]

    class _Wire:
        async def current_published(
            self, request: CurrentPublishedRequest
        ) -> CurrentPublishedResponse:
            bound = current_tenant_context.get()
            seen.append(
                (request, None if bound is None else bound.credential_hash.get_secret_value())
            )
            return CurrentPublishedResponse(ref=WorkflowVersionRef(workflow_id=WF, version=4))

        async def trigger_nodes(self, request: TriggerNodesRequest) -> TriggerNodesResponse:
            bound = current_tenant_context.get()
            seen.append(
                (request, None if bound is None else bound.credential_hash.get_secret_value())
            )
            return TriggerNodesResponse(nodes=nodes)

    client = WorkflowsClient(_Wire())  # type: ignore[arg-type]
    ctx = _ctx()
    ref = await client.current_published(ctx, WF)
    assert ref == WorkflowVersionRef(workflow_id=WF, version=4)
    assert await client.trigger_nodes(ctx, ref) == nodes
    # A publish's follow names the publish on both reads (OpenAgenticFramework#562); none else.
    await client.current_published(ctx, WF, operation_id="publishWorkflow")
    await client.trigger_nodes(ctx, ref, operation_id="publishWorkflow")
    sent = [getattr(request, "operation_id", "missing") for request, _ in seen]
    assert sent == [None, None, "publishWorkflow", "publishWorkflow"]
    assert seen[:2] == [
        (CurrentPublishedRequest(workflow_id=WF), "b" * 64),
        (TriggerNodesRequest(ref=ref), "b" * 64),
    ]


async def test_the_follow_reads_send_the_operation_they_are_given() -> None:
    """OpenAgenticFramework#562: a publish's follow names ``publishWorkflow`` on both M08 reads;
    every other caller of these two helpers sends none."""
    m08 = _M08(WorkflowVersionRef(workflow_id=WF, version=1), [_hook("hook")])
    await require_published(m08, _ctx(), _target(), operation_id="publishWorkflow")
    await read_trigger_nodes(m08, _ctx(), _target(), operation_id="publishWorkflow")
    await require_published(m08, _ctx(), _target())
    await read_trigger_nodes(m08, _ctx(), _target())
    assert m08.operations == ["publishWorkflow", "publishWorkflow", None, None]
