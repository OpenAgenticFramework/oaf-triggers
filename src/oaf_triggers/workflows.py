# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Workflow targets follow publish and stop (contract M11 section 2, design 6.8; oaf-triggers#5).

A trigger whose target is a workflow names one **published version** of it, as an agent trigger
does (``agent_targets``), and the same three rules hold:

* **Create and enable check it.** ``require_published`` asks M08's ``current_published`` under the
  caller's own credential and refuses with ``trigger.target_not_published`` unless the named
  version is the workflow's live one. A draft, a stopped workflow, an older version, a workflow M08
  does not know and another tenant's workflow are all that one refusal, and so is the check that
  cannot be made (no M08 wired).
* **Create and enable check the caller may run it.** A trigger starts the workflow on outside
  input, which is what publishing it decides, so ``require_runnable`` asks M01 for M08's
  ``workflow.publish`` on that workflow (builder, shareable). M08 declares no separate "run"
  action (M08 section 3 *Actions declared for M1*), and ``workflow.read`` would let a viewer open a
  public webhook onto someone else's workflow. A refusal is ``trigger.target_not_published``, so
  the answer does not say which workflows exist.
* **Publish and stop move every trigger of the workflow**, in one transaction under the
  publisher's credential, found by ``(target_kind, target_id)`` under row-level security.

**On publish the trigger nodes decide** (fix I18). Inside ``set_triggers_enabled_for(enabled=True)``
M11 reads the published version's nodes back through ``M08.trigger_nodes`` and ``plan_publish``
matches them to the workflow's triggers by ``source_node_id``:

* a node with no trigger gets one, created here with ``source_node_id`` = the node id; a webhook
  made this way has **no secret** until its node panel calls ``rotateTriggerSecret`` (shown once),
  and until then ``oaf.resolve_webhook_endpoint`` finds nothing for its URL, so every call is
  refused exactly as for an unknown URL;
* a node whose trigger exists (same node id, same kind) **keeps it**: retargeted to the new
  version and turned on, its URL and its secret unchanged; a spec that changed is written onto the
  same rows (a webhook whose ``auth_mode`` changed loses its old secret, which cannot verify the
  new mode, and refuses until rotated);
* a trigger whose node is gone is turned **off** and keeps its ``source_node_id``, so a later
  version that brings the node back gets the same URL back; a node id that now names another kind
  of trigger gets a new trigger of that kind, and the old one is turned off the same way (it keeps
  its node id, so the node taking its old kind back gets the old trigger back);
* a workflow trigger made by ``createTrigger`` (no node) is retargeted and turned on, as an agent's.

A node M11 cannot serve yet (inbound email, oaf-triggers#6; connector watchers, oaf-triggers#7)
refuses the call with ``trigger.kind_not_available``, as ``createTrigger`` refuses them; so does a
node spec M11 rejects (``trigger.schedule_invalid``, ``trigger.time_zone_invalid``, a watcher URL
that is not allowed), and any failure to read the nodes. Such a refusal for the **live** version
**fails closed**: every trigger of the workflow is turned off in the same transaction, then the
error is returned, so the previous version's triggers cannot fire for a version that is no longer
live, and nothing fires until a publish M11 accepts. M08 answers its publish with that error and
the version stays committed with its triggers off (M08 section 3 step 12). A call for a version
that is not live (stale) is refused and changes nothing.

**Serialisation** is the agent rule with the workflow's own key, ``WORKFLOW_LIFECYCLE_KEY``: M11
takes it before any trigger row's lock in create, enable and ``set_triggers_enabled_for``, and asks
``current_published`` while holding it. oaf-api's M08 ``publishWorkflow``, ``stopWorkflow`` and
``deleteWorkflow`` must take exactly this expression as their first statement and call M11 only
after their commit, as M06 does for agents.

**A late stop is ignored**: a stop names the version it stopped, and when ``current_published``
answers a newer version under the lock the stop changes nothing. Any other answer (not published,
not found, M08 unreachable, a timeout) applies the stop, because off is the side that fails safe.

Suspension: a publish retargets a trigger a suspension turned off but leaves it off; a stop clears
the flag as it turns the trigger off (rule 6, contract section 4), as for agents.
"""

import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m08_workflows import TriggerNodeSpec, WorkflowVersionRef
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.errors import ApiError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

__all__ = [
    "WORKFLOW_LIFECYCLE_KEY",
    "WORKFLOW_PUBLISH",
    "Existing",
    "Plan",
    "Workflows",
    "count_on",
    "lock_workflow",
    "locked_triggers",
    "newer_published",
    "plan_publish",
    "read_trigger_nodes",
    "require_published",
    "require_runnable",
]

#: M08's action for publish and stop (M08 ``ACTIONS``): asked on the workflow before M11 moves its
#: triggers, and before a person points a new trigger at it.
WORKFLOW_PUBLISH = "workflow.publish"

#: The advisory lock key M11 and M08 share for one workflow of the scope's tenant. oaf-api's M08
#: service must take exactly this expression in ``publishWorkflow``, ``stopWorkflow`` and
#: ``deleteWorkflow``; a key that differs there silently ends the serialisation.
WORKFLOW_LIFECYCLE_KEY = (
    "hashtextextended('oaf.workflow_lifecycle:' || current_setting('app.tenant_id') || ':' "
    "|| :workflow, 0)"
)


class Workflows(Protocol):
    """M08's two reads M11 makes (``WorkflowsInternalV1``, caller ``triggers``)."""

    async def current_published(
        self, ctx: TenantContext, workflow_id: str, *, operation_id: str | None = None
    ) -> WorkflowVersionRef:
        """The live version; ``workflow.not_published`` when draft or stopped. ``operation_id`` is
        the publish a follow serves (M08 *Amendments (2026-11-27, OpenAgenticFramework#562)*)."""
        ...

    async def trigger_nodes(
        self, ctx: TenantContext, ref: WorkflowVersionRef, *, operation_id: str | None = None
    ) -> list[TriggerNodeSpec]:
        """The version's webhook, schedule, watcher and email trigger nodes."""
        ...


class Authorizes(Protocol):
    """M01's ``authorize`` (``ports.Identity``)."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...


def _not_published() -> ApiError:
    return ApiError("trigger.target_not_published", status=409)


_NOT_THERE = ("workflow.not_published", "workflow.not_found", "workflow.version_not_found")


async def require_published(
    workflows: Workflows | None,
    ctx: TenantContext,
    target: TriggerTarget,
    *,
    operation_id: str | None = None,
) -> None:
    """Refuse unless ``target`` is the workflow's current published version. ``operation_id`` is
    sent on M08's read: the publish a follow serves, or none."""
    if workflows is None:
        raise _not_published()  # a check that cannot tell must refuse
    try:
        live = await workflows.current_published(ctx, target.id, operation_id=operation_id)
    except ApiError as exc:
        if exc.code in _NOT_THERE:
            raise _not_published() from None
        raise
    if live.workflow_id != target.id or live.version != target.version:
        raise _not_published()


async def newer_published(
    workflows: Workflows | None, ctx: TenantContext, target: TriggerTarget
) -> bool:
    """Whether a version newer than ``target.version`` is live (a late stop). Only a definite answer
    about this workflow naming a higher version says so; every other answer, any failure to read
    one included, is ``False`` and the stop applies. Cancellation still propagates."""
    if workflows is None:
        return False
    try:
        live = await workflows.current_published(ctx, target.id)
    except Exception:  # unproven is not newer: the stop applies
        return False
    return live.workflow_id == target.id and live.version > target.version


async def require_runnable(identity: Authorizes, ctx: TenantContext, target: TriggerTarget) -> None:
    """Refuse unless the caller holds ``workflow.publish`` on ``target``'s workflow.

    ``auth.forbidden`` and a workflow M01 cannot find are ``trigger.target_not_published``; any
    other refusal is passed on as it is, never turned into a pass."""
    try:
        await identity.authorize(
            ctx, WORKFLOW_PUBLISH, Target(ref=TargetRef(kind="workflow", id=target.id))
        )
    except ApiError as exc:
        if exc.code in ("auth.forbidden", "workflow.not_found"):
            raise _not_published() from None
        raise


async def read_trigger_nodes(
    workflows: Workflows | None,
    ctx: TenantContext,
    target: TriggerTarget,
    *,
    operation_id: str | None = None,
) -> list[TriggerNodeSpec]:
    """The published version's trigger nodes, each node id once.

    A version M08 cannot find is ``trigger.target_not_published``; a list naming one node id twice
    is refused rather than guessed at (M08 keeps node ids unique within a graph)."""
    if workflows is None:
        raise _not_published()
    try:
        nodes = await workflows.trigger_nodes(
            ctx,
            WorkflowVersionRef(workflow_id=target.id, version=target.version),
            operation_id=operation_id,
        )
    except ApiError as exc:
        if exc.code in _NOT_THERE:
            raise _not_published() from None
        raise
    seen: set[str] = set()
    for node in nodes:
        if node.node_id in seen:
            raise ApiError(
                "request.validation", status=400, details={"field": "trigger_nodes.node_id"}
            )
        seen.add(node.node_id)
    return list(nodes)


_LOCK_WORKFLOW = text(f"SELECT pg_advisory_xact_lock({WORKFLOW_LIFECYCLE_KEY})")


async def lock_workflow(conn: AsyncConnection, workflow_id: str) -> None:
    """Hold the workflow's lifecycle lock until the transaction ends (before any trigger row
    lock). Re-entrant within one transaction."""
    await conn.execute(_LOCK_WORKFLOW, {"workflow": workflow_id})


@dataclass(frozen=True)
class Existing:
    """One trigger of the workflow, as ``plan_publish`` reads it."""

    id: uuid.UUID
    kind: str
    source_node_id: str | None
    enabled: bool
    disabled_by_suspension: bool
    target_version: int
    spec: dict[str, Any]


_LOCK_WORKFLOW_TRIGGERS = text(
    "SELECT id, kind, source_node_id, enabled, disabled_by_suspension, target_version, spec "
    "FROM m11_triggers.triggers WHERE target_kind = 'workflow' AND target_id = :workflow "
    "ORDER BY id FOR UPDATE"
)


async def locked_triggers(conn: AsyncConnection, workflow_id: str) -> list[Existing]:
    """Every trigger of the workflow in the caller's tenant, row-locked, oldest id first."""
    rows = (await conn.execute(_LOCK_WORKFLOW_TRIGGERS, {"workflow": workflow_id})).mappings()
    return [
        Existing(
            id=r["id"],
            kind=r["kind"],
            source_node_id=r["source_node_id"],
            enabled=r["enabled"],
            disabled_by_suspension=r["disabled_by_suspension"],
            target_version=r["target_version"],
            spec=dict(r["spec"]),
        )
        for r in rows
    ]


@dataclass
class Plan:
    """What a publish does to a workflow's triggers (module docstring)."""

    #: Nodes with no trigger of their kind: each gets a new trigger.
    create: list[TriggerNodeSpec] = field(default_factory=list)
    #: A trigger and the node it stays with (``None``: made by ``createTrigger``, no node).
    keep: list[tuple[Existing, TriggerNodeSpec | None]] = field(default_factory=list)
    #: Triggers whose node is gone, or names another kind now: turned off, still naming it.
    drop: list[Existing] = field(default_factory=list)


def plan_publish(existing: list[Existing], nodes: list[TriggerNodeSpec]) -> Plan:
    """Match a published version's trigger nodes to the workflow's triggers by node id.

    A trigger matches its node when the node id and the kind agree. Of two triggers of one kind
    naming the same node (only possible through rows written outside this module), the oldest id
    keeps the node and the other is turned off, so a node never has two triggers on.
    """
    by_node = {node.node_id: node for node in nodes}
    plan = Plan()
    claimed: set[str] = set()
    for row in existing:
        if row.source_node_id is None:
            plan.keep.append((row, None))
            continue
        node = by_node.get(row.source_node_id)
        if node is None:
            plan.drop.append(row)
        elif node.kind != row.kind or row.source_node_id in claimed:
            plan.drop.append(row)
        else:
            claimed.add(row.source_node_id)
            plan.keep.append((row, node))
    plan.create = [node for node in nodes if node.node_id not in claimed]
    return plan


_COUNT_ON = text(
    "SELECT count(*) FROM m11_triggers.triggers "
    "WHERE target_kind = 'workflow' AND target_id = :workflow AND enabled"
)


async def count_on(conn: AsyncConnection, workflow_id: str) -> int:
    """How many of the workflow's triggers are on."""
    return int((await conn.execute(_COUNT_ON, {"workflow": workflow_id})).scalar_one())
