# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The agent target check and M06's client, without a database (oaf-triggers#4)."""

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m06_agents import (
    AgentVersionRef,
    CurrentPublishedRequest,
    CurrentPublishedResponse,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_triggers.agent_targets import newer_published, require_published, require_runnable
from oaf_triggers.clients import AgentsClient


def _ctx() -> TenantContext:
    return TenantContext(
        tenant_id=new_id("ten"),
        actor=Actor(kind="user", id=new_id("usr")),
        credential="session",
        credential_hash=SecretStr("a" * 64),
        source="ui",
        request_id=new_id("req"),
    )


class _M06:
    def __init__(self, answer: AgentVersionRef | ApiError) -> None:
        self.answer = answer

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef:
        if isinstance(self.answer, ApiError):
            raise self.answer
        return self.answer


AGENT = new_id("agt")


@pytest.mark.parametrize(
    "answer",
    [
        ApiError("agent.not_published", status=409),
        ApiError("agent.not_found", status=404),
        AgentVersionRef(agent_id=AGENT, version=2),  # live, but another version
        AgentVersionRef(agent_id=new_id("agt"), version=1),  # an answer about another agent
    ],
)
async def test_anything_but_the_live_version_is_not_published(
    answer: AgentVersionRef | ApiError,
) -> None:
    with pytest.raises(ApiError) as refused:
        await require_published(
            _M06(answer), _ctx(), TriggerTarget(kind="agent", id=AGENT, version=1)
        )
    assert (refused.value.code, refused.value.status) == ("trigger.target_not_published", 409)


async def test_no_m06_refuses_and_other_failures_are_not_hidden() -> None:
    target = TriggerTarget(kind="agent", id=AGENT, version=1)
    with pytest.raises(ApiError) as refused:
        await require_published(None, _ctx(), target)
    assert refused.value.code == "trigger.target_not_published"
    # M06 being unreachable is not "not published": the caller sees the failure as it is.
    with pytest.raises(ApiError) as failed:
        await require_published(_M06(ApiError("platform.unavailable", status=503)), _ctx(), target)
    assert failed.value.code == "platform.unavailable"
    await require_published(_M06(AgentVersionRef(agent_id=AGENT, version=1)), _ctx(), target)


async def test_the_agents_client_forwards_the_callers_credential() -> None:
    seen: list[tuple[CurrentPublishedRequest, str | None]] = []

    class _Wire:
        async def current_published(
            self, request: CurrentPublishedRequest
        ) -> CurrentPublishedResponse:
            bound = current_tenant_context.get()
            seen.append(
                (request, None if bound is None else bound.credential_hash.get_secret_value())
            )
            return CurrentPublishedResponse(
                ref=AgentVersionRef(agent_id=request.agent_id, version=3)
            )

    ctx = _ctx()
    ref = await AgentsClient(_Wire()).current_published(ctx, AGENT)  # type: ignore[arg-type]
    assert ref == AgentVersionRef(agent_id=AGENT, version=3)
    assert seen == [(CurrentPublishedRequest(agent_id=AGENT), "a" * 64)]


class _M01:
    def __init__(self, refusal: ApiError | None) -> None:
        self.refusal = refusal
        self.asked: list[tuple[str, str | None]] = []

    async def authorize(self, ctx: TenantContext, action: str, target: object = None) -> None:
        self.asked.append((action, None if target is None else target.ref.id))  # type: ignore[attr-defined]
        if self.refusal is not None:
            raise self.refusal


@pytest.mark.parametrize(
    "refusal",
    [ApiError("auth.forbidden", status=403), ApiError("agent.not_found", status=404)],
)
async def test_not_allowed_to_run_is_the_same_answer_as_not_there(refusal: ApiError) -> None:
    m01 = _M01(refusal)
    with pytest.raises(ApiError) as refused:
        await require_runnable(m01, _ctx(), TriggerTarget(kind="agent", id=AGENT, version=1))
    assert (refused.value.code, refused.value.status) == ("trigger.target_not_published", 409)
    assert m01.asked == [("agent.run", AGENT)]


async def test_a_run_check_that_could_not_be_made_is_not_a_pass() -> None:
    m01 = _M01(ApiError("platform.unavailable", status=503))
    with pytest.raises(ApiError) as refused:
        await require_runnable(m01, _ctx(), TriggerTarget(kind="agent", id=AGENT, version=1))
    assert refused.value.code == "platform.unavailable"
    await require_runnable(_M01(None), _ctx(), TriggerTarget(kind="agent", id=AGENT, version=1))


@pytest.mark.parametrize(
    "failure",
    [
        ApiError("platform.unavailable", status=503),
        TimeoutError("no answer"),
        ConnectionError("reset"),
        ValueError("malformed reply"),
    ],
    ids=["refusal", "timeout", "transport", "malformed"],
)
async def test_a_stop_applies_when_the_live_version_cannot_be_read(failure: Exception) -> None:
    """Round 1 of oaf-triggers#31: unproven is not newer. Whatever stops the read -- a refusal, a
    timeout, a transport error, a reply that does not parse -- the stop is applied."""

    class _Broken:
        async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef:
            raise failure

    target = TriggerTarget(kind="agent", id=AGENT, version=1)
    assert await newer_published(_Broken(), _ctx(), target) is False
    assert await newer_published(None, _ctx(), target) is False


async def test_only_a_definite_newer_version_skips_a_stop() -> None:
    target = TriggerTarget(kind="agent", id=AGENT, version=2)
    assert await newer_published(_M06(AgentVersionRef(agent_id=AGENT, version=3)), _ctx(), target)
    for same_or_older in (2, 1):
        live = AgentVersionRef(agent_id=AGENT, version=same_or_older)
        assert not await newer_published(_M06(live), _ctx(), target)
    other = AgentVersionRef(agent_id=new_id("agt"), version=9)
    assert not await newer_published(_M06(other), _ctx(), target)
