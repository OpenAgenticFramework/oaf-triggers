# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Workflow targets against Postgres (oaf-triggers#5, phase 4 Task 5f).

M8 calls ``set_triggers_enabled_for`` after a workflow's publish and stop commit. On publish M11
reads the version's trigger nodes back through ``M08.trigger_nodes`` and creates, keeps or turns off
the workflow's triggers by node id; on stop it turns every one off. A webhook created this way has
no secret until ``rotateTriggerSecret``, and refuses every call until then.

M08 is the ``Workflows`` stand-in of ``admin_support``; the nodes are the kernel's own
``TriggerNodeSpec`` with M11's spec models.
"""

import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import psycopg
import pytest
from oaf_kernel.contracts.m08_workflows import TriggerNodeSpec
from oaf_kernel.contracts.m11_triggers import (
    EmailSpec,
    ScheduleSpec,
    TriggerCreate,
    TriggerTarget,
    WatcherSpec,
    WebhookSpec,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id

from tests.db.admin_support import Wiring, context
from tests.db.test_webhooks import NOW, Signing, build

RESOLVE = "SELECT endpoint_id FROM oaf.resolve_webhook_endpoint(%s)"


def workflow(workflow_id: str, version: int) -> TriggerTarget:
    return TriggerTarget(kind="workflow", id=workflow_id, version=version)


def hook(node_id: str = "hook", **spec: Any) -> TriggerNodeSpec:
    return TriggerNodeSpec(node_id=node_id, kind="webhook", spec=WebhookSpec(**spec))


def nightly(node_id: str = "nightly", **spec: Any) -> TriggerNodeSpec:
    fields = {"time_zone": "Europe/Madrid", "daily_at": "09:00", **spec}
    return TriggerNodeSpec(node_id=node_id, kind="schedule", spec=ScheduleSpec(**fields))


def feed(node_id: str = "feed") -> TriggerNodeSpec:
    spec = WatcherSpec(source="rss", url="https://feeds.example.com/news.xml")
    return TriggerNodeSpec(node_id=node_id, kind="watcher", spec=spec)


def rows_of(
    su: psycopg.Connection, workflow_id: str, tenant: uuid.UUID | None = None
) -> dict[str, dict[str, Any]]:
    """The workflow's triggers by node id, oldest first (``manual:<id>``: one no node holds; a
    later trigger of another kind on the same node is ``<node>:<kind>``). Read as the superuser,
    so ``tenant`` narrows it to one tenant where another holds the same workflow id."""
    cur = su.execute(
        "SELECT t.id, t.kind, t.source_node_id, t.target_version, t.enabled, "
        "t.disabled_by_suspension, t.created_by_id, e.hook_token, e.auth_mode, e.secret_id, "
        "e.header_key_hash, e.response_mode "
        "FROM m11_triggers.triggers t LEFT JOIN m11_triggers.webhook_endpoints e "
        "ON e.trigger_id = t.id WHERE t.target_kind = 'workflow' AND t.target_id = %s "
        "AND (%s::uuid IS NULL OR t.tenant_id = %s::uuid) ORDER BY t.id",
        (workflow_id, tenant, tenant),
    )
    names = [d.name for d in cur.description or ()]
    found: dict[str, dict[str, Any]] = {}
    for values in cur.fetchall():
        row = dict(zip(names, values, strict=True))
        node = row["source_node_id"]
        key = f"manual:{row['id']}" if node is None else node
        if key in found:
            assert found[key]["kind"] != row["kind"], f"two {row['kind']} triggers hold {key}"
            key = f"{key}:{row['kind']}"
        assert key not in found
        found[key] = row
    return found


def event_types(su: psycopg.Connection, trigger: uuid.UUID) -> list[str]:
    return [
        t
        for (t,) in su.execute(
            "SELECT type FROM m11_triggers.outbox WHERE trigger_id = %s ORDER BY seq", (trigger,)
        )
    ]


def resolves(su: psycopg.Connection, token: str) -> bool:
    return bool(su.execute(RESOLVE, (token,)).fetchall())


async def test_publish_creates_trigger_per_trigger_node(wiring: Wiring) -> None:
    tenant, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly(), feed()])

    on = await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True)

    assert on == 3
    found = rows_of(wiring.su, wf)
    assert set(found) == {"hook", "nightly", "feed"}
    for node_id, kind in (("hook", "webhook"), ("nightly", "schedule"), ("feed", "watcher")):
        row = found[node_id]
        assert (row["kind"], row["target_version"], row["enabled"]) == (kind, v1, True)
        assert row["created_by_id"] == ctx.actor.id  # the publisher's
        types = event_types(wiring.su, row["id"])
        assert types == ["trigger.trigger.created"]
    # The webhook has its URL and no secret of either kind; nothing went to M3.
    assert found["hook"]["secret_id"] is None and found["hook"]["header_key_hash"] is None
    assert wiring.vault.secrets == {}
    schedule = wiring.su.execute(
        "SELECT time_zone, daily_at, next_fire_at IS NOT NULL FROM m11_triggers.schedules "
        "WHERE trigger_id = %s",
        (found["nightly"]["id"],),
    ).fetchone()
    assert schedule == ("Europe/Madrid", "09:00", True)
    watcher = wiring.su.execute(
        "SELECT source, url FROM m11_triggers.watchers WHERE trigger_id = %s",
        (found["feed"]["id"],),
    ).fetchone()
    assert watcher == ("rss", "https://feeds.example.com/news.xml")
    # Each creation is audited, and shown like any trigger.
    created = [e.target_id for e, _ in wiring.audit.entries if e.action == "trigger.created"]
    assert len(created) == 3
    listed = await wiring.service.get_trigger(ctx, created[0])
    assert listed.target == workflow(wf, v1)
    # M08 was asked under the publisher's own credential, and M1 for workflow.publish on it.
    assert {h for _, h in wiring.workflows.asked} == {ctx.credential_hash.get_secret_value()}
    assert (ctx.tenant_id, "workflow.publish", wf) in wiring.identity.calls
    # Both reads of the follow name the publish it serves (OpenAgenticFramework#562).
    assert wiring.workflows.operations == [
        ("current_published", "publishWorkflow"),
        ("trigger_nodes", "publishWorkflow"),
    ]

    # The same call again creates nothing and writes nothing.
    audits = len(wiring.audit.entries)
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True) == 3
    assert len(wiring.audit.entries) == audits
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.triggers WHERE tenant_id = %s", (tenant,)
    ).fetchone() == (3,)


@pytest.mark.parametrize("stop_between", [False, True], ids=["republish", "stop-then-publish"])
async def test_republish_keeps_trigger_of_unchanged_node(
    wiring: Wiring, stop_between: bool
) -> None:
    """The Done-when: a republish keeps a webhook's URL and secret for an unchanged node id."""
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly()])
    await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True)
    first = rows_of(wiring.su, wf)
    trigger_id = from_uuid(first["hook"]["id"], "trg")
    issued = await wiring.service.rotate_webhook_secret(ctx, trigger_id)
    shown = await wiring.service.get_trigger(ctx, trigger_id)
    handle = rows_of(wiring.su, wf)["hook"]["secret_id"]
    assert handle is not None

    if stop_between:
        wiring.workflows.stop(ctx.tenant_id, wf)
        assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), False) == 0
        assert not resolves(wiring.su, first["hook"]["hook_token"])
    # Version 2 keeps both node ids; the webhook's response mode changed, its auth mode did not.
    v2 = wiring.workflows.publish(
        ctx.tenant_id, wf, [hook(response_mode="with_result"), nightly(daily_at="10:30")]
    )
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v2), True) == 2

    second = rows_of(wiring.su, wf)
    assert set(second) == {"hook", "nightly"}
    for node_id in ("hook", "nightly"):
        assert second[node_id]["id"] == first[node_id]["id"]
        assert (second[node_id]["target_version"], second[node_id]["enabled"]) == (v2, True)
    assert second["hook"]["hook_token"] == first["hook"]["hook_token"]
    assert second["hook"]["secret_id"] == handle
    assert second["hook"]["response_mode"] == "with_result"
    # The same URL, the same secret: M3 still holds it and still verifies the value shown once.
    again = await wiring.service.get_trigger(ctx, trigger_id)
    assert again.url == shown.url and again.target == workflow(wf, v2)
    assert wiring.vault.verifies(handle, issued.secret.get_secret_value())
    assert wiring.vault.deleted == []
    assert resolves(wiring.su, second["hook"]["hook_token"])
    # The kept schedule took the new time.
    assert wiring.su.execute(
        "SELECT daily_at FROM m11_triggers.schedules WHERE trigger_id = %s",
        (second["nightly"]["id"],),
    ).fetchone() == ("10:30",)
    assert event_types(wiring.su, second["hook"]["id"])[-1] in (
        "trigger.trigger.enabled",
        "trigger.trigger.updated",
    )


async def test_removed_trigger_node_disables_its_trigger(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly(), hook("swap")])
    await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True)
    first = rows_of(wiring.su, wf)

    # Version 2 drops "nightly", and "swap" is now a schedule: another kind of trigger.
    v2 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly("swap")])
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v2), True) == 2

    second = rows_of(wiring.su, wf)
    removed = second["nightly"]
    assert removed["id"] == first["nightly"]["id"]
    assert (removed["enabled"], removed["target_version"]) == (False, v1)
    assert event_types(wiring.su, removed["id"])[-1] == "trigger.trigger.disabled"
    # The old "swap" webhook is off, still naming its node; a new schedule trigger serves the node.
    assert second["swap"]["id"] == first["swap"]["id"]
    assert (second["swap"]["kind"], second["swap"]["enabled"]) == ("webhook", False)
    assert second["swap:schedule"]["enabled"] and second["swap:schedule"]["target_version"] == v2
    assert not resolves(wiring.su, first["swap"]["hook_token"])
    disabled = [e.target_id for e, _ in wiring.audit.entries if e.action == "trigger.disabled"]
    assert len(disabled) == 2

    # A version that brings "nightly" back gets the same trigger back, on.
    v3 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly(), nightly("swap")])
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v3), True) == 3
    third = rows_of(wiring.su, wf)
    assert third["nightly"]["id"] == first["nightly"]["id"] and third["nightly"]["enabled"]
    assert third["swap"]["enabled"] is False  # the old webhook stays off: its kind is not back

    # "swap" a webhook again: the old webhook comes back with its URL, the schedule goes off.
    v4 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly(), hook("swap")])
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v4), True) == 3
    fourth = rows_of(wiring.su, wf)
    assert fourth["swap"]["enabled"] and fourth["swap"]["hook_token"] == first["swap"]["hook_token"]
    assert fourth["swap:schedule"]["enabled"] is False


@pytest.mark.parametrize("kind", ["workflow"])
async def test_stopping_target_disables_its_triggers(wiring: Wiring, kind: str) -> None:
    tenant, ctx = wiring.tenant_ctx()
    wf, other_wf = new_id("wf"), new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly()])
    await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True)
    wiring.workflows.publish(ctx.tenant_id, other_wf, [hook()])
    await wiring.service.set_triggers_enabled_for(ctx, workflow(other_wf, 1), True)
    # A trigger made by createTrigger on the live version follows the stop too.
    manual, _ = await wiring.service.create_trigger(
        ctx, TriggerCreate(target=workflow(wf, v1), webhook=WebhookSpec())
    )
    # Another tenant's trigger on a workflow with the same id is never reached (ADR 0014).
    _, elsewhere = wiring.tenant_ctx()
    wiring.workflows.publish(elsewhere.tenant_id, wf, [hook()])
    await wiring.service.set_triggers_enabled_for(elsewhere, workflow(wf, 1), True)
    # A trigger a suspension turned off: the stop clears the flag.
    found = rows_of(wiring.su, wf, tenant)
    wiring.su.execute(
        "UPDATE m11_triggers.triggers SET enabled = false, disabled_by_suspension = true "
        "WHERE id = %s",
        (found["nightly"]["id"],),
    )

    wiring.workflows.stop(ctx.tenant_id, wf)
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), False) == 0

    for row in (found["hook"], found["nightly"]):
        state = wiring.su.execute(
            "SELECT enabled, disabled_by_suspension FROM m11_triggers.triggers WHERE id = %s",
            (row["id"],),
        ).fetchone()
        assert state == (False, False)
    assert (await wiring.service.get_trigger(ctx, manual.id)).enabled is False
    assert not resolves(wiring.su, found["hook"]["hook_token"])
    assert rows_of(wiring.su, other_wf)["hook"]["enabled"] is True
    theirs = wiring.su.execute(
        "SELECT enabled FROM m11_triggers.triggers WHERE target_id = %s AND tenant_id <> %s",
        (wf, tenant),
    ).fetchall()
    assert theirs == [(True,)]
    # Stopping again changes nothing and writes nothing.
    audits = len(wiring.audit.entries)
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), False) == 0
    assert len(wiring.audit.entries) == audits


async def test_a_late_stop_after_a_newer_publish_changes_nothing(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    wiring.workflows.publish(ctx.tenant_id, wf, [hook()])
    v2 = wiring.workflows.publish(ctx.tenant_id, wf, [hook()])
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v2), True) == 1
    # The stop of version 1 arrives after version 2's publish call.
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, 1), False) == 1
    assert rows_of(wiring.su, wf)["hook"]["enabled"] is True

    # A stop M08 cannot answer about is applied: off is the side that fails safe.
    async def times_out(c: Any, workflow_id: str) -> Any:
        raise TimeoutError("no answer")

    wiring.workflows.current_published = times_out  # type: ignore[method-assign,assignment]
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, 1), False) == 0
    assert rows_of(wiring.su, wf)["hook"]["enabled"] is False


@pytest.mark.parametrize("kind", ["workflow"])
async def test_trigger_on_unpublished_target_refused(wiring: Wiring, kind: str) -> None:
    tenant, ctx = wiring.tenant_ctx()
    never, stopped, live = new_id("wf"), new_id("wf"), new_id("wf")
    wiring.workflows.publish(ctx.tenant_id, live, [])
    wiring.workflows.publish(ctx.tenant_id, live, [])  # live is version 2
    wiring.workflows.publish(ctx.tenant_id, stopped, [])
    wiring.workflows.stop(ctx.tenant_id, stopped)
    _, other = wiring.tenant_ctx()
    theirs = new_id("wf")
    wiring.workflows.publish(other.tenant_id, theirs, [])
    cases = [workflow(never, 1), workflow(live, 1), workflow(live, 3), workflow(stopped, 1)]
    cases.append(workflow(theirs, 1))
    schedule = ScheduleSpec(time_zone="UTC", every_minutes=5)
    for target in cases:
        for req in (
            TriggerCreate(target=target, webhook=WebhookSpec()),
            TriggerCreate(target=target, schedule=schedule),
        ):
            with pytest.raises(ApiError) as refused:
                await wiring.service.create_trigger(ctx, req)
            assert (refused.value.code, refused.value.status) == (
                "trigger.target_not_published",
                409,
            )
    # Published and live, but the caller may not publish it: the same answer.
    wiring.identity.refuse_on.add(("workflow.publish", live))
    with pytest.raises(ApiError) as refused:
        await wiring.service.create_trigger(
            ctx, TriggerCreate(target=workflow(live, 2), webhook=WebhookSpec())
        )
    assert (refused.value.code, refused.value.details) == ("trigger.target_not_published", {})
    assert wiring.vault.secrets == {}
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.triggers WHERE tenant_id = %s", (tenant,)
    ).fetchone() == (0,)

    # The live version, with the right, is accepted; once stopped it cannot be turned back on.
    wiring.identity.refuse_on.clear()
    trigger, issued = await wiring.service.create_trigger(
        ctx, TriggerCreate(target=workflow(live, 2), webhook=WebhookSpec())
    )
    assert issued is not None and trigger.target == workflow(live, 2)
    await wiring.service.set_trigger_enabled(ctx, trigger.id, False)
    wiring.workflows.stop(ctx.tenant_id, live)
    with pytest.raises(ApiError) as refused:
        await wiring.service.set_trigger_enabled(ctx, trigger.id, True)
    assert refused.value.code == "trigger.target_not_published"


@pytest.fixture
async def client(wiring: Wiring, run_committed: str) -> AsyncIterator[httpx.AsyncClient]:
    _, http = build(wiring, wiring.orchestrator, Signing(wiring), lambda: NOW)
    async with http:
        yield http


async def test_webhook_created_by_publish_refuses_until_secret_rotated(
    wiring: Wiring, client: httpx.AsyncClient
) -> None:
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(
        ctx.tenant_id, wf, [hook("signed"), hook("keyed", auth_mode="header_key")]
    )
    await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True)
    found = rows_of(wiring.su, wf)

    # On, and with a URL, but no secret: every call is the one 404 an unknown URL gets.
    for node_id in ("signed", "keyed"):
        token = found[node_id]["hook_token"]
        assert found[node_id]["enabled"] and not resolves(wiring.su, token)
        for headers in ({}, {"OAF-Webhook-Key": "guess"}):
            answer = await client.post(f"/v1/hooks/{token}", content=b"{}", headers=headers)
            assert answer.status_code == 404
            assert answer.json()["error"]["code"] == "webhook.address_not_found"
    assert wiring.orchestrator.starts == []

    # The node panel rotates: the secret is shown once, and the URL starts answering.
    keyed_id = from_uuid(found["keyed"]["id"], "trg")
    issued = await wiring.service.rotate_webhook_secret(ctx, keyed_id)
    answer = await client.post(
        f"/v1/hooks/{found['keyed']['hook_token']}",
        content=b'{"n": 1}',
        headers={"OAF-Webhook-Key": issued.secret.get_secret_value()},
    )
    assert answer.status_code == 202, answer.text
    signed_id = from_uuid(found["signed"]["id"], "trg")
    await wiring.service.rotate_webhook_secret(ctx, signed_id)
    assert resolves(wiring.su, found["signed"]["hook_token"])
    # The other webhook's URL still refuses: rotating one gives the other nothing.
    assert [s.trigger_id for s in wiring.orchestrator.starts] == [keyed_id]


async def test_a_changed_auth_mode_retires_the_secret_and_refuses_until_rotated(
    wiring: Wiring,
) -> None:
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook()])
    await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True)
    row = rows_of(wiring.su, wf)["hook"]
    await wiring.service.rotate_webhook_secret(ctx, from_uuid(row["id"], "trg"))
    handle = rows_of(wiring.su, wf)["hook"]["secret_id"]

    v2 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(auth_mode="header_key")])
    await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v2), True)

    after = rows_of(wiring.su, wf)["hook"]
    assert after["hook_token"] == row["hook_token"]
    assert (after["auth_mode"], after["secret_id"], after["header_key_hash"]) == (
        "header_key",
        None,
        None,
    )
    assert handle in wiring.vault.deleted and handle not in wiring.vault.secrets
    assert not resolves(wiring.su, after["hook_token"])


@pytest.mark.parametrize(
    ("node", "code"),
    [
        (
            # Served since oaf-triggers#6; an allowlist that names no address is still refused.
            TriggerNodeSpec(
                node_id="mail", kind="email", spec=EmailSpec(sender_allowlist=["not an address"])
            ),
            "request.validation",
        ),
        (
            TriggerNodeSpec(
                node_id="mail",
                kind="watcher",
                spec=WatcherSpec(source="rss", connection_id="con_" + "1" * 32),
            ),
            "trigger.kind_not_available",
        ),
        (nightly("mail", daily_at="9:00"), "trigger.schedule_invalid"),
        (nightly("mail", time_zone="Mars/Olympus"), "trigger.time_zone_invalid"),
    ],
    ids=["email", "connector", "schedule", "zone"],
)
async def test_a_node_m11_cannot_serve_refuses_the_publish_and_turns_the_workflow_off(
    wiring: Wiring, node: TriggerNodeSpec, code: str
) -> None:
    """Fail closed: the refused version is the live one, so no trigger of the workflow may stay on
    for the version it replaced. Nothing is created for the refused version."""
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly()])
    await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True)
    before = rows_of(wiring.su, wf)

    v2 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), node])
    with pytest.raises(ApiError) as refused:
        await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v2), True)

    assert refused.value.code == code and refused.value.details["node_id"] == "mail"
    after = rows_of(wiring.su, wf)
    assert set(after) == set(before) == {"hook", "nightly"}  # nothing created for "mail"
    for node_id in ("hook", "nightly"):
        assert after[node_id]["id"] == before[node_id]["id"]
        assert (after[node_id]["enabled"], after[node_id]["target_version"]) == (False, v1)
        assert event_types(wiring.su, after[node_id]["id"])[-1] == "trigger.trigger.disabled"


async def test_a_refused_publish_of_the_live_version_switches_the_old_triggers_off(
    wiring: Wiring,
) -> None:
    """v1's webhook is on; v2 is live with a connector node M11 cannot serve: the publish call is
    refused and v1's webhook is off, so it cannot start a run for a version that is not live."""
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook()])
    await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True)
    row = rows_of(wiring.su, wf)["hook"]
    await wiring.service.rotate_webhook_secret(ctx, from_uuid(row["id"], "trg"))
    assert resolves(wiring.su, row["hook_token"])

    connector = TriggerNodeSpec(
        node_id="mail",
        kind="watcher",
        spec=WatcherSpec(source="rss", connection_id="con_" + "1" * 32),
    )
    v2 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), connector])
    with pytest.raises(ApiError) as refused:
        await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v2), True)

    assert refused.value.code == "trigger.kind_not_available"
    assert rows_of(wiring.su, wf)["hook"]["enabled"] is False
    assert not resolves(wiring.su, row["hook_token"])
    assert [
        e.action for e, _ in wiring.audit.entries if e.target_id == from_uuid(row["id"], "trg")
    ][-1] == "trigger.disabled"
    # A publish M11 accepts turns the kept webhook back on, URL and secret unchanged.
    v3 = wiring.workflows.publish(ctx.tenant_id, wf, [hook()])
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v3), True) == 1
    assert resolves(wiring.su, row["hook_token"])


async def test_a_publish_call_for_a_version_that_is_not_live_changes_nothing(
    wiring: Wiring,
) -> None:
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook()])
    await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True)
    before = rows_of(wiring.su, wf)
    wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly()])
    wiring.workflows.publish(ctx.tenant_id, wf, [hook()])  # 3 is live; a call for 2 is stale
    for stale in (workflow(wf, 2), workflow(new_id("wf"), 1)):
        with pytest.raises(ApiError) as refused:
            await wiring.service.set_triggers_enabled_for(ctx, stale, True)
        assert refused.value.code == "trigger.target_not_published"
    assert rows_of(wiring.su, wf) == before


async def test_following_a_workflow_needs_publish_permission_and_a_publish_credential(
    wiring: Wiring,
) -> None:
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook()])
    wiring.identity.refuse_on.add(("workflow.publish", wf))
    for enabled in (True, False):
        with pytest.raises(ApiError) as refused:
            await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), enabled)
        assert refused.value.code == "auth.forbidden"
    assert rows_of(wiring.su, wf) == {}
    wiring.identity.refuse_on.clear()
    for kind in ("job", "file_link"):
        job = context(wiring.rows.credential(kind, tenant=wiring.rows.tenant()))
        with pytest.raises(ApiError) as refused:
            await wiring.service.set_triggers_enabled_for(job, workflow(wf, v1), True)
        assert refused.value.code == "auth.credential_kind_not_accepted"


async def test_the_live_version_is_read_under_the_shared_workflow_lock(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook()])
    wiring.workflows.probe = wiring.su

    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), True) == 1
    assert wiring.workflows.locked == [True]

    wiring.workflows.locked.clear()
    trigger, _ = await wiring.service.create_trigger(
        ctx, TriggerCreate(target=workflow(wf, v1), webhook=WebhookSpec())
    )
    assert wiring.workflows.locked == [False, True]  # the first check, then under the lock

    wiring.workflows.locked.clear()
    await wiring.service.set_trigger_enabled(ctx, trigger.id, False)
    await wiring.service.set_trigger_enabled(ctx, trigger.id, True)
    assert wiring.workflows.locked == [True]

    wiring.workflows.locked.clear()
    wiring.workflows.stop(ctx.tenant_id, wf)
    assert await wiring.service.set_triggers_enabled_for(ctx, workflow(wf, v1), False) == 0
    assert wiring.workflows.locked == [True]
    # Released with the transaction.
    wiring.workflows.locked.clear()
    v2 = wiring.workflows.publish(ctx.tenant_id, wf, [])
    await wiring.workflows.current_published(ctx, wf)
    assert wiring.workflows.locked == [False] and v2 == 2


# --- M8's start and stop of a live version's triggers (OpenAgenticFramework#657) ------------------


async def test_a_trigger_operation_changes_only_the_live_version(wiring: Wiring) -> None:
    """Stop and start turn the live version's triggers off and on with the workflow still
    published; one naming another version, or a workflow that is stopped, is refused and changes
    nothing, where a stop of the workflow itself would be ignored or applied."""
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly()])
    call = wiring.service.set_triggers_enabled_for
    assert await call(ctx, workflow(wf, v1), True) == 2
    wiring.workflows.operations.clear()
    assert await call(ctx, workflow(wf, v1), False, operation_id="stopWorkflowTriggers") == 0
    assert wiring.workflows.operations == [("current_published", "stopWorkflowTriggers")]
    assert not any(row["enabled"] for row in rows_of(wiring.su, wf).values())
    wiring.workflows.operations.clear()
    assert await call(ctx, workflow(wf, v1), True, operation_id="startWorkflowTriggers") == 2
    assert wiring.workflows.operations == [
        ("current_published", "startWorkflowTriggers"),
        ("trigger_nodes", "startWorkflowTriggers"),
    ]
    v2 = wiring.workflows.publish(ctx.tenant_id, wf, [hook(), nightly()])
    assert await call(ctx, workflow(wf, v2), True) == 2
    before = rows_of(wiring.su, wf)
    for live in (True, False):
        if not live:
            wiring.workflows.stop(ctx.tenant_id, wf)
        for enabled, operation in (
            (False, "stopWorkflowTriggers"),
            (True, "startWorkflowTriggers"),
        ):
            with pytest.raises(ApiError) as refused:
                await call(ctx, workflow(wf, v1), enabled, operation_id=operation)
            assert refused.value.code == "trigger.target_not_published"
        assert rows_of(wiring.su, wf) == before


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize(
    "failure", [TimeoutError("no answer"), ApiError("platform.unavailable", status=503)]
)
async def test_a_live_version_that_cannot_be_read_is_not_published(
    wiring: Wiring, failure: Exception, enabled: bool
) -> None:
    """A read that fails is ``trigger.target_not_published`` and changes nothing; the control is a
    stop of the workflow itself, which applies when M08 does not answer."""
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook()])
    call = wiring.service.set_triggers_enabled_for
    assert await call(ctx, workflow(wf, v1), True) == 1

    async def times_out(c: Any, workflow_id: str, *, operation_id: str | None = None) -> Any:
        raise failure

    wiring.workflows.current_published = times_out  # type: ignore[method-assign,assignment]
    operation = "startWorkflowTriggers" if enabled else "stopWorkflowTriggers"
    with pytest.raises(ApiError) as refused:
        await call(ctx, workflow(wf, v1), enabled, operation_id=operation)
    assert refused.value.code == "trigger.target_not_published"
    assert rows_of(wiring.su, wf)["hook"]["enabled"] is True
    assert await call(ctx, workflow(wf, v1), False) == 0


async def test_a_refused_start_changes_nothing(wiring: Wiring) -> None:
    """A start that cannot set every trigger up leaves what runs running; a publish's follow turns
    everything off then (the control)."""
    _, ctx = wiring.tenant_ctx()
    wf = new_id("wf")
    v1 = wiring.workflows.publish(ctx.tenant_id, wf, [hook()])
    call = wiring.service.set_triggers_enabled_for
    assert await call(ctx, workflow(wf, v1), True) == 1

    async def refuses(c: Any, ref: Any, *, operation_id: str | None = None) -> Any:
        raise ApiError("platform.unavailable", status=503)

    wiring.workflows.trigger_nodes = refuses  # type: ignore[method-assign,assignment]
    with pytest.raises(ApiError):
        await call(ctx, workflow(wf, v1), True, operation_id="startWorkflowTriggers")
    assert rows_of(wiring.su, wf)["hook"]["enabled"] is True
    with pytest.raises(ApiError):
        await call(ctx, workflow(wf, v1), True)
    assert rows_of(wiring.su, wf)["hook"]["enabled"] is False
