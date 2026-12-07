# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A publish follow names the publish it serves to M01 (OpenAgenticFramework#562).

M08's ``publishWorkflow`` and M06's ``publishAgent`` call M11 after their commit, under the
publisher's forwarded credential. For the assistant's run that credential is admitted by M01 only
while it serves one of its ``allowed_operations`` (R12), and the operation the gateway set in
``oaf-api`` does not cross into this process: without ``operation_id`` M01 refused the run, the
API answered the committed publish with ``auth.forbidden``, and the workflow stayed published with
no trigger at all (measured on a kept install, 27 Nov 2026).

These need no database: the check is the first thing the follow does, so the fake M01 records what
it was asked and stops the call there.
"""

from typing import Any

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import AuthorizeRequest, Target
from oaf_kernel.contracts.m11_triggers import SetTriggersEnabledForRequest, TriggerTarget
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_triggers.admin.service import TriggerService
from oaf_triggers.clients import IdentityClient
from oaf_triggers.internal import TriggersInternal


class _Stop(Exception):
    """Raised by the fake M01 once it has recorded the check, so nothing after it runs."""


class _M01:
    def __init__(self) -> None:
        self.asked: list[tuple[str, str, str, str | None]] = []

    async def authorize(
        self,
        ctx: TenantContext,
        action: str,
        target: Target | None = None,
        *,
        operation_id: str | None = None,
    ) -> None:
        assert target is not None
        self.asked.append((action, target.ref.kind, target.ref.id, operation_id))
        raise _Stop


def _service(m01: _M01) -> TriggerService:
    unused: Any = object()  # never reached: the fake M01 stops the call first
    return TriggerService(
        engine=unused,
        worker_engine=unused,
        identity=m01,
        vault=unused,
        orchestrator=unused,
        audit=unused,
        public_url="https://api.example.invalid",
    )


def _run_ctx() -> TenantContext:
    return TenantContext(
        tenant_id=new_id("ten"),
        actor=Actor(kind="user", id=new_id("usr")),
        credential="run",
        credential_hash=SecretStr("h" * 64),
        source="assistant",
        request_id=new_id("req"),
    )


@pytest.mark.parametrize(
    ("kind", "action", "operation"),
    [
        ("workflow", "workflow.publish", "publishWorkflow"),
        ("agent", "agent.publish", "publishAgent"),
    ],
)
async def test_a_publish_follow_names_the_publish_it_serves(
    kind: str, action: str, operation: str
) -> None:
    m01 = _M01()
    target_id = new_id("wf" if kind == "workflow" else "agt")
    with pytest.raises(_Stop):
        await _service(m01).set_triggers_enabled_for(
            _run_ctx(), TriggerTarget(kind=kind, id=target_id, version=3), True
        )
    assert m01.asked == [(action, kind, target_id, operation)]


@pytest.mark.parametrize(
    ("kind", "action"), [("workflow", "workflow.publish"), ("agent", "agent.publish")]
)
async def test_a_stop_follow_names_no_operation(kind: str, action: str) -> None:
    """A stop or delete is not a publish, so it is never checked as one: the assistant is given
    neither, and a person's credential is decided without an operation."""
    m01 = _M01()
    target_id = new_id("wf" if kind == "workflow" else "agt")
    with pytest.raises(_Stop):
        await _service(m01).set_triggers_enabled_for(
            _run_ctx(), TriggerTarget(kind=kind, id=target_id, version=3), False
        )
    assert m01.asked == [(action, kind, target_id, None)]


class _Wire:
    def __init__(self) -> None:
        self.sent: list[AuthorizeRequest] = []

    async def authorize(self, request: AuthorizeRequest) -> None:
        self.sent.append(request)


async def test_the_client_puts_the_operation_on_the_wire() -> None:
    wire = _Wire()
    client = IdentityClient(wire)  # type: ignore[arg-type]
    target = Target.model_validate({"ref": {"kind": "workflow", "id": "wf_1"}})
    await client.authorize(_run_ctx(), "workflow.publish", target, operation_id="publishWorkflow")
    await client.authorize(_run_ctx(), "workflow.publish", target)
    assert [r.operation_id for r in wire.sent] == ["publishWorkflow", None]


@pytest.mark.parametrize(
    ("enabled", "operation"), [(True, "startWorkflowTriggers"), (False, "stopWorkflowTriggers")]
)
async def test_a_trigger_operation_names_itself_to_m01(enabled: bool, operation: str) -> None:
    """OpenAgenticFramework#657: the assistant's run is admitted to the start or the stop a person
    approved, and to nothing else."""
    m01 = _M01()
    target_id = new_id("wf")
    with pytest.raises(_Stop):
        await _service(m01).set_triggers_enabled_for(
            _run_ctx(),
            TriggerTarget(kind="workflow", id=target_id, version=3),
            enabled,
            operation_id=operation,
        )
    assert m01.asked == [("workflow.publish", "workflow", target_id, operation)]


@pytest.mark.parametrize(
    ("kind", "enabled", "operation", "code"),
    [
        ("workflow", True, "stopWorkflowTriggers", "request.validation"),
        ("workflow", False, "startWorkflowTriggers", "request.validation"),
        ("workflow", False, "publishWorkflow", "request.validation"),
        ("agent", True, "startWorkflowTriggers", "request.validation"),
        ("agent", True, "publishWorkflow", "request.validation"),
        ("workflow", True, "publishAgent", "request.validation"),
        ("workflow", True, "deleteWorkflow", "auth.forbidden"),
    ],
)
async def test_a_set_operation_must_match_the_call(
    kind: Any, enabled: bool, operation: str, code: str
) -> None:
    m01 = _M01()
    target = TriggerTarget(kind=kind, id=new_id("wf" if kind == "workflow" else "agt"), version=3)
    with pytest.raises(ApiError) as refused:
        await _service(m01).set_triggers_enabled_for(
            _run_ctx(), target, enabled, operation_id=operation
        )
    assert refused.value.code == code and m01.asked == []


@pytest.mark.parametrize("operation", [None, "stopWorkflowTriggers"])
async def test_the_listener_passes_the_operation_on(operation: str | None) -> None:
    seen: list[Any] = []

    class _Service:
        async def set_triggers_enabled_for(
            self, ctx: Any, target: Any, enabled: bool, *, operation_id: str | None = None
        ) -> int:
            seen.append((enabled, operation_id))
            return 2

    request = SetTriggersEnabledForRequest(
        target=TriggerTarget(kind="workflow", id=new_id("wf"), version=3),
        enabled=False,
        operation_id=operation,
    )
    with bind_credential(_run_ctx()):
        answer = await TriggersInternal(_Service()).set_triggers_enabled_for(request)  # type: ignore[arg-type]
    assert answer.on == 2 and seen == [(False, operation)]


def test_a_body_from_a_caller_on_an_earlier_kernel_still_parses() -> None:
    body = {"target": {"kind": "workflow", "id": new_id("wf"), "version": 3}, "enabled": True}
    assert SetTriggersEnabledForRequest.model_validate(body).operation_id is None
