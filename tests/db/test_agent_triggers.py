# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Agent targets against Postgres (oaf-triggers#4, phase 3 Task 7).

A trigger may start an agent, and only the agent's **current published version** (6.6, M06's
``current_published``). M6 calls ``set_triggers_enabled_for`` on publish and stop: publish
retargets every trigger of the agent to the new version and turns it on; stop turns every one of
them off. The test button on an agent trigger is one firing through the firing's own job
credential, like any other.

M06 is the ``Agents`` stand-in of ``admin_support``: it answers ``current_published`` from what the
test told it is live, and ``agent.not_published`` otherwise.
"""

import uuid
from typing import Any

import psycopg
import pytest
from oaf_kernel.contracts.m11_triggers import (
    ScheduleSpec,
    TriggerCreate,
    TriggerTarget,
    WebhookSpec,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id

from tests.db.admin_support import Wiring, context, trigger_uuid


def agent(agent_id: str, version: int) -> TriggerTarget:
    return TriggerTarget(kind="agent", id=agent_id, version=version)


def hook_for(target: TriggerTarget, **kw: Any) -> TriggerCreate:
    return TriggerCreate(target=target, webhook=WebhookSpec(), **kw)


def schedule_for(target: TriggerTarget) -> TriggerCreate:
    return TriggerCreate(
        target=target, schedule=ScheduleSpec(time_zone="Europe/Madrid", daily_at="09:00")
    )


def stored(su: psycopg.Connection, trigger: uuid.UUID) -> tuple[str, str, int, bool, bool]:
    found = su.execute(
        "SELECT target_kind, target_id, target_version, enabled, disabled_by_suspension "
        "FROM m11_triggers.triggers WHERE id = %s",
        (trigger,),
    ).fetchone()
    assert found is not None
    return found


def event_types(su: psycopg.Connection, trigger: uuid.UUID) -> list[str]:
    return [
        t
        for (t,) in su.execute(
            "SELECT type FROM m11_triggers.outbox WHERE trigger_id = %s ORDER BY seq", (trigger,)
        )
    ]


async def test_trigger_on_unpublished_target_refused(wiring: Wiring) -> None:
    tenant, ctx = wiring.tenant_ctx()
    draft = new_id("agt")
    stopped = new_id("agt")
    live = new_id("agt")
    wiring.agents.live[(ctx.tenant_id, live)] = 3
    cases = [
        agent(draft, 1),  # never published: M06 answers agent.not_published
        agent(live, 2),  # published, but not the live version
        agent(live, 4),  # a version that does not exist yet
    ]
    wiring.agents.live[(ctx.tenant_id, stopped)] = 1
    wiring.agents.stop(ctx.tenant_id, stopped)
    cases.append(agent(stopped, 1))
    for target in cases:
        for req in (hook_for(target), schedule_for(target)):
            with pytest.raises(ApiError) as refused:
                await wiring.service.create_trigger(ctx, req)
            assert (refused.value.code, refused.value.status) == (
                "trigger.target_not_published",
                409,
            )
    # Nothing was written, and no secret was stored for a refused webhook.
    assert wiring.vault.secrets == {}
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.triggers WHERE tenant_id = %s", (tenant,)
    ).fetchone() == (0,)
    # The check ran under the caller's own credential, never a borrowed one.
    assert set(wiring.agents.asked) == {ctx.credential_hash.get_secret_value()}

    # The live version is accepted, and needs no admin (that is the diagnostic target's gate).
    wiring.identity.refuse.add("run.start_diagnostic")
    trigger, issued = await wiring.service.create_trigger(ctx, hook_for(agent(live, 3)))
    assert issued is not None and trigger.enabled
    assert trigger.target == agent(live, 3)
    assert stored(wiring.su, trigger_uuid(trigger.id))[:3] == ("agent", live, 3)


async def test_another_tenants_published_agent_is_not_published_here(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    _, other = wiring.tenant_ctx()
    theirs = new_id("agt")
    wiring.agents.live[(other.tenant_id, theirs)] = 1
    with pytest.raises(ApiError) as refused:
        await wiring.service.create_trigger(ctx, hook_for(agent(theirs, 1)))
    assert refused.value.code == "trigger.target_not_published"


async def test_enabling_a_trigger_of_a_stopped_agent_is_refused(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    agt = new_id("agt")
    wiring.agents.live[(ctx.tenant_id, agt)] = 1
    trigger, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 1)))
    await wiring.service.set_trigger_enabled(ctx, trigger.id, False)
    wiring.agents.stop(ctx.tenant_id, agt)
    with pytest.raises(ApiError) as refused:
        await wiring.service.set_trigger_enabled(ctx, trigger.id, True)
    assert refused.value.code == "trigger.target_not_published"
    assert stored(wiring.su, trigger_uuid(trigger.id))[3] is False


async def test_stopping_target_disables_its_triggers(wiring: Wiring) -> None:
    tenant, ctx = wiring.tenant_ctx()
    agt, other_agt = new_id("agt"), new_id("agt")
    wiring.agents.live[(ctx.tenant_id, agt)] = 2
    wiring.agents.live[(ctx.tenant_id, other_agt)] = 1
    hook, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 2)))
    slot, _ = await wiring.service.create_trigger(ctx, schedule_for(agent(agt, 2)))
    untouched, _ = await wiring.service.create_trigger(ctx, hook_for(agent(other_agt, 1)))
    # Another tenant's trigger on an agent with the same id is never reached (ADR 0014).
    _, elsewhere_ctx = wiring.tenant_ctx()
    wiring.agents.live[(elsewhere_ctx.tenant_id, agt)] = 2
    elsewhere, _ = await wiring.service.create_trigger(elsewhere_ctx, hook_for(agent(agt, 2)))
    # A trigger the suspension turned off stays off after a stop, and no reactivation brings it
    # back: the stop is the later decision.
    wiring.su.execute(
        "UPDATE m11_triggers.triggers SET enabled = false, disabled_by_suspension = true "
        "WHERE id = %s",
        (trigger_uuid(slot.id),),
    )

    on = await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 2), False)

    assert on == 0
    for t in (hook, slot):
        _, _, version, enabled, by_suspension = stored(wiring.su, trigger_uuid(t.id))
        assert (version, enabled, by_suspension) == (2, False, False)
    assert stored(wiring.su, trigger_uuid(untouched.id))[3] is True
    assert stored(wiring.su, trigger_uuid(elsewhere.id))[3] is True
    assert event_types(wiring.su, trigger_uuid(hook.id))[-1] == "trigger.trigger.disabled"
    # A stopped agent's webhook URL stops answering at once: its endpoint is no longer live.
    token = wiring.su.execute(
        "SELECT hook_token FROM m11_triggers.webhook_endpoints WHERE trigger_id = %s",
        (trigger_uuid(hook.id),),
    ).fetchone()
    assert token is not None
    resolve = "SELECT * FROM oaf.resolve_webhook_endpoint(%s)"
    assert wiring.su.execute(resolve, (token[0],)).fetchall() == []
    # The stop is audited per trigger, with before and after.
    actions = [e.action for e, _ in wiring.audit.entries if e.target_id in (hook.id, slot.id)]
    assert actions.count("trigger.disabled") == 1  # the slot was already off: nothing changed
    # M1 was asked the same thing M6 asks before a stop: agent.publish on that agent.
    assert (ctx.tenant_id, "agent.publish", agt) in wiring.identity.calls
    # Stopping again changes nothing and writes nothing.
    before = len(wiring.audit.entries)
    assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 2), False) == 0
    assert len(wiring.audit.entries) == before
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.triggers WHERE tenant_id = %s AND enabled", (tenant,)
    ).fetchone() == (1,)  # only the other agent's


async def test_republish_retargets_agent_triggers_to_new_version(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    agt = new_id("agt")
    wiring.agents.live[(ctx.tenant_id, agt)] = 1
    hook, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 1)))
    slot, _ = await wiring.service.create_trigger(ctx, schedule_for(agent(agt, 1)))
    suspended, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 1)))
    # Off by a suspension before the stop: the stop clears the flag, so the publish turns it on.
    wiring.su.execute(
        "UPDATE m11_triggers.triggers SET enabled = false, disabled_by_suspension = true "
        "WHERE id = %s",
        (trigger_uuid(suspended.id),),
    )

    # Stop version 1, then publish version 2.
    assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 1), False) == 0
    wiring.agents.live[(ctx.tenant_id, agt)] = 2
    on = await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 2), True)

    assert on == 3
    for t in (hook, slot, suspended):
        assert stored(wiring.su, trigger_uuid(t.id)) == ("agent", agt, 2, True, False)
    shown = await wiring.service.get_trigger(ctx, hook.id)
    assert shown.target == agent(agt, 2) and shown.enabled
    types = event_types(wiring.su, trigger_uuid(hook.id))
    assert types[-2:] == ["trigger.trigger.updated", "trigger.trigger.enabled"]

    # A publish while the triggers are on (no stop between) retargets them and keeps them on.
    wiring.agents.live[(ctx.tenant_id, agt)] = 3
    assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 3), True) == 3
    assert stored(wiring.su, trigger_uuid(slot.id))[2:4] == (3, True)
    # The webhook still answers on the same URL, now starting version 3.
    assert (await wiring.service.get_trigger(ctx, hook.id)).url == shown.url


async def test_a_trigger_off_by_suspension_stays_off_on_publish(wiring: Wiring) -> None:
    """Rule 6: only reactivation turns back on what a suspension turned off."""
    _, ctx = wiring.tenant_ctx()
    agt = new_id("agt")
    wiring.agents.live[(ctx.tenant_id, agt)] = 1
    hook, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 1)))
    wiring.su.execute(
        "UPDATE m11_triggers.triggers SET enabled = false, disabled_by_suspension = true "
        "WHERE id = %s",
        (trigger_uuid(hook.id),),
    )
    wiring.agents.live[(ctx.tenant_id, agt)] = 2
    assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 2), True) == 0
    assert stored(wiring.su, trigger_uuid(hook.id)) == ("agent", agt, 2, False, True)


async def test_set_triggers_enabled_for_admits_the_publish_credentials_only(
    wiring: Wiring,
) -> None:
    agt = new_id("agt")
    # api_key, and run: an assistant publish is on behalf of a person (R20).
    for kind in ("api_key", "run"):
        tenant = wiring.rows.tenant()
        ctx = context(wiring.rows.credential(kind, tenant=tenant))
        assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 1), False) == 0
    for kind in ("job", "file_link"):
        tenant = wiring.rows.tenant()
        ctx = context(wiring.rows.credential(kind, tenant=tenant))
        with pytest.raises(ApiError) as refused:
            await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 1), True)
        assert refused.value.code == "auth.credential_kind_not_accepted"
    _, ctx = wiring.tenant_ctx()
    wiring.identity.refuse.add("agent.publish")
    with pytest.raises(ApiError) as refused:
        await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 1), True)
    assert refused.value.code == "auth.forbidden"
    wiring.identity.refuse.clear()
    # The diagnostic target has no publish (workflow targets follow publish: oaf-triggers#5).
    with pytest.raises(ApiError) as refused:
        await wiring.service.set_triggers_enabled_for(
            ctx, TriggerTarget(kind="diagnostic", id="diagnostic", version=1), True
        )
    assert refused.value.code == "trigger.kind_not_available"


async def test_test_button_starts_through_a_firing_job(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    agt = new_id("agt")
    wiring.agents.live[(ctx.tenant_id, agt)] = 1
    hook, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 1), max_running=2))
    run_id = await wiring.service.fire_test(ctx, hook.id, {"question": "hi"})

    (start,) = wiring.orchestrator.starts
    # A live job credential bound to this firing, of the caller's tenant, never the caller's own.
    assert start.credential_live
    assert start.ctx.credential == "job" and start.ctx.tenant_id == ctx.tenant_id
    assert start.ctx.credential_hash.get_secret_value() != ctx.credential_hash.get_secret_value()
    assert (start.trigger_id, start.run_id, start.input) == (hook.id, run_id, {"question": "hi"})
    assert start.limits.max_running == 2
    firing, outcome, source = wiring.su.execute(
        "SELECT id, outcome, source FROM m11_triggers.trigger_firings WHERE trigger_id = %s",
        (trigger_uuid(hook.id),),
    ).fetchone() or (None, None, None)
    assert (outcome, source) == ("started", "test")
    # Revoked once the answer is known.
    assert [
        live
        for (live,) in wiring.su.execute(
            "SELECT NOT revoked AND expires_at > now() FROM oaf.credentials "
            "WHERE bound_source_id = %s",
            (firing,),
        )
    ] == [False]

    # Once the agent is stopped (no live version) its triggers are off, and the test button
    # starts nothing: Run now on a stopped trigger needs its target still live (#656).
    del wiring.agents.live[(ctx.tenant_id, agt)]
    await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 1), False)
    with pytest.raises(ApiError) as refused:
        await wiring.service.fire_test(ctx, hook.id, {})
    assert refused.value.code == "trigger.disabled"
    assert len(wiring.orchestrator.starts) == 1


async def test_creating_a_trigger_needs_run_permission_on_the_agent(wiring: Wiring) -> None:
    """The trigger starts the agent on its creator's behalf, so the creator must be able to run it
    (M06's ``agent.run``); "not yours to run" and "not there" are the same answer."""
    tenant, ctx = wiring.tenant_ctx()
    theirs, missing = new_id("agt"), new_id("agt")
    wiring.agents.live[(ctx.tenant_id, theirs)] = 1  # published and live: only the right is missing
    wiring.identity.refuse_on.add(("agent.run", theirs))
    answers = []
    for target in (agent(theirs, 1), agent(missing, 1)):
        for req in (hook_for(target), schedule_for(target)):
            with pytest.raises(ApiError) as refused:
                await wiring.service.create_trigger(ctx, req)
            answers.append((refused.value.code, refused.value.status, repr(refused.value.details)))
    assert set(answers) == {("trigger.target_not_published", 409, "{}")}
    assert (ctx.tenant_id, "agent.run", theirs) in wiring.identity.calls
    assert wiring.vault.secrets == {}
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.triggers WHERE tenant_id = %s", (tenant,)
    ).fetchone() == (0,)

    # The right granted, the same agent is accepted.
    wiring.identity.refuse_on.clear()
    trigger, _ = await wiring.service.create_trigger(ctx, hook_for(agent(theirs, 1)))
    assert trigger.target == agent(theirs, 1)


async def test_a_publish_call_for_a_version_that_is_not_live_changes_nothing(
    wiring: Wiring,
) -> None:
    """``set_triggers_enabled_for(enabled=True)`` re-reads the live version: a publish call that
    arrives after a stop, a delete or a later publish is refused and writes nothing."""
    _, ctx = wiring.tenant_ctx()
    agt = new_id("agt")
    wiring.agents.live[(ctx.tenant_id, agt)] = 1
    hook, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 1)))
    slot, _ = await wiring.service.create_trigger(ctx, schedule_for(agent(agt, 1)))

    def snapshot() -> tuple[Any, ...]:
        return (
            stored(wiring.su, trigger_uuid(hook.id)),
            stored(wiring.su, trigger_uuid(slot.id)),
            event_types(wiring.su, trigger_uuid(hook.id)),
            event_types(wiring.su, trigger_uuid(slot.id)),
            len(wiring.audit.entries),
        )

    async def refused_and_unchanged(target: Any) -> None:
        before = snapshot()
        with pytest.raises(ApiError) as refused:
            await wiring.service.set_triggers_enabled_for(ctx, target, True)
        assert (refused.value.code, refused.value.status) == ("trigger.target_not_published", 409)
        assert snapshot() == before

    # Republished as 3 while a call for 2 was in flight: the triggers stay on version 1.
    wiring.agents.live[(ctx.tenant_id, agt)] = 3
    await refused_and_unchanged(agent(agt, 2))
    assert stored(wiring.su, trigger_uuid(hook.id))[2:4] == (1, True)

    # Stopped: the stop's own call turns them off, and a late publish call does not turn them on.
    wiring.agents.stop(ctx.tenant_id, agt)
    await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 1), False)
    await refused_and_unchanged(agent(agt, 3))
    assert stored(wiring.su, trigger_uuid(hook.id))[2:4] == (1, False)

    # An agent M06 no longer knows (deleted) is the same refusal.
    async def gone(c: Any, agent_id: str) -> Any:
        raise ApiError("agent.not_found", status=404)

    wiring.agents.current_published = gone  # type: ignore[method-assign]
    await refused_and_unchanged(agent(agt, 3))


async def test_the_live_version_is_read_under_the_shared_agent_lock(wiring: Wiring) -> None:
    """Create, enable and a publish call read ``current_published`` while holding the agent's
    lifecycle lock under the key oaf-api's publish and stop take, so neither can commit between
    the check and the write (``agent_targets``)."""
    _, ctx = wiring.tenant_ctx()
    agt = new_id("agt")
    wiring.agents.live[(ctx.tenant_id, agt)] = 1
    wiring.agents.probe = wiring.su

    trigger, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 1)))
    # The first check is outside any transaction; the re-check before the insert is under it.
    assert wiring.agents.locked == [False, True]

    wiring.agents.locked.clear()
    await wiring.service.set_trigger_enabled(ctx, trigger.id, False)
    await wiring.service.set_trigger_enabled(ctx, trigger.id, True)
    assert wiring.agents.locked == [True]

    wiring.agents.locked.clear()
    wiring.agents.live[(ctx.tenant_id, agt)] = 2
    assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 2), True) == 1
    assert wiring.agents.locked == [True]
    # Released with the transaction: nothing holds it now.
    wiring.agents.locked.clear()
    await wiring.agents.current_published(ctx, agt)
    assert wiring.agents.locked == [False]


async def test_a_late_stop_after_a_newer_publish_changes_nothing(wiring: Wiring) -> None:
    """oaf-triggers#30: M6 calls after each commit, so a stop of version 1 can arrive after the
    publish of version 2 has already turned the triggers on for it. That stop is ignored."""
    _, ctx = wiring.tenant_ctx()
    agt = new_id("agt")
    wiring.agents.live[(ctx.tenant_id, agt)] = 1
    hook, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 1)))
    slot, _ = await wiring.service.create_trigger(ctx, schedule_for(agent(agt, 1)))
    # Stop 1 and publish 2 committed at M6; the publish's call arrives first.
    wiring.agents.live[(ctx.tenant_id, agt)] = 2
    assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 2), True) == 2
    events = event_types(wiring.su, trigger_uuid(hook.id))
    audits = len(wiring.audit.entries)

    assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 1), False) == 2

    for t in (hook, slot):
        assert stored(wiring.su, trigger_uuid(t.id)) == ("agent", agt, 2, True, False)
    assert event_types(wiring.su, trigger_uuid(hook.id)) == events
    assert len(wiring.audit.entries) == audits

    # A stop of the live version itself is applied, and so is one M06 cannot answer about:
    # turning triggers off is the side that fails safe.
    wiring.agents.stop(ctx.tenant_id, agt)
    assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 2), False) == 0
    assert stored(wiring.su, trigger_uuid(hook.id))[3] is False
    wiring.agents.live[(ctx.tenant_id, agt)] = 3
    await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 3), True)

    live = wiring.agents.current_published

    async def unreachable(c: Any, agent_id: str) -> Any:
        raise ApiError("platform.unavailable", status=503)

    wiring.agents.current_published = unreachable  # type: ignore[method-assign]
    assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 2), False) == 0
    assert stored(wiring.su, trigger_uuid(slot.id))[3] is False

    # Not only a refusal: a read that times out is the same fail-safe (round 1 of #31).
    wiring.agents.current_published = live  # type: ignore[method-assign]
    wiring.agents.live[(ctx.tenant_id, agt)] = 4
    await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 4), True)
    assert stored(wiring.su, trigger_uuid(slot.id))[3] is True

    async def times_out(c: Any, agent_id: str) -> Any:
        raise TimeoutError("no answer")

    wiring.agents.current_published = times_out  # type: ignore[method-assign]
    assert await wiring.service.set_triggers_enabled_for(ctx, agent(agt, 3), False) == 0
    assert stored(wiring.su, trigger_uuid(slot.id))[3] is False


async def test_enabling_a_trigger_needs_run_permission_on_the_agent(wiring: Wiring) -> None:
    """oaf-triggers#30: turning a trigger on starts the agent on the trigger's behalf, so the person
    enabling it must be able to run the agent, as its creator had to."""
    _, ctx = wiring.tenant_ctx()
    agt = new_id("agt")
    wiring.agents.live[(ctx.tenant_id, agt)] = 1
    trigger, _ = await wiring.service.create_trigger(ctx, hook_for(agent(agt, 1)))
    await wiring.service.set_trigger_enabled(ctx, trigger.id, False)
    wiring.identity.refuse_on.add(("agent.run", agt))
    with pytest.raises(ApiError) as refused:
        await wiring.service.set_trigger_enabled(ctx, trigger.id, True)
    assert (refused.value.code, refused.value.status) == ("trigger.target_not_published", 409)
    assert stored(wiring.su, trigger_uuid(trigger.id))[3] is False
    # Turning it off is never refused, and the right granted, it turns on.
    await wiring.service.set_trigger_enabled(ctx, trigger.id, False)
    wiring.identity.refuse_on.clear()
    assert (await wiring.service.set_trigger_enabled(ctx, trigger.id, True)).enabled
