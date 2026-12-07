# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Agent targets follow publish and stop (contract M11 phase 3, design 6.6; oaf-triggers#4).

A trigger whose target is an agent names one **published version** of it. Two rules keep that
true:

* **Create and enable check it.** ``require_published`` asks M06's ``current_published`` under the
  caller's own credential (the tenant is that credential's, never an argument) and refuses with
  ``trigger.target_not_published`` unless the named version is the agent's live one. A draft, a
  stopped agent, an older version and another tenant's agent are all the same refusal. The check
  that cannot be made (no M06 wired) refuses too: it never guesses that an agent is published.
* **Publish and stop move every trigger of the agent.** M6 calls ``set_triggers_enabled_for`` (in
  ``oaf_triggers.admin.service``), which applies ``follow_target`` in one transaction under the
  caller's credential: on **publish** every trigger of the agent is retargeted to the new version
  and turned on; on **stop** every one is turned off. The rows are found by ``(target_kind,
  target_id)`` under row-level security, so an agent and a workflow sharing an id, and another
  tenant's agent, are never touched.

**Create checks the owner may run the agent.** A trigger starts the agent on its creator's behalf,
so ``require_runnable`` asks M01's ``authorize`` for M06's ``agent.run`` on that agent before the
published check (``agent.run`` is shareable: below admin, an operator reaches what it created or
what is shared with it). A refusal there is the same ``trigger.target_not_published`` as a missing
agent, so the answer does not tell a caller which agents exist that it may not run.

**Publish and stop are serialised with create and enable, across both services.** M11 and M06
take one transaction-scoped advisory lock on the agent, keyed by ``AGENT_LIFECYCLE_KEY``:

* oaf-api's ``publishAgent`` (its write transaction) and ``stopAgent`` and ``deleteAgent`` take
  it as their first statement, before the agent row, and hold it until the agent's new state is
  committed; they call ``set_triggers_enabled_for`` only after that commit;
* M11 takes it before any trigger row's lock in create, enable and ``set_triggers_enabled_for``,
  and asks ``current_published`` **while holding it**.

Advisory locks are per database, and both services use the same one, so the lock holds across the
two processes. While M11 holds it no publish or stop can commit, and a publish or stop that holds
it has committed by the time M11 gets it; either way the ``current_published`` M11 reads under the
lock is the agent's state until M11's own transaction commits. That is why a create whose first
check passed just before a stop either commits first (and the stop's call turns it off) or waits
and is refused, and why ``set_triggers_enabled_for(enabled=True)`` re-reads the live version under
the lock and changes nothing when the call is stale (a later stop or publish got there first).
Re-checking against an M06 row instead would mean M11 locking another module's table, which rules
4 forbids. The key is the tenant (the scope's own, so two tenants never wait on each other) and
the ``agt_`` id, which is canonical (lowercase hex, ``oaf_kernel.ids``).

**A late stop is ignored** (oaf-triggers#30). M6 calls ``set_triggers_enabled_for`` after each
commit, so a stop's call and a later publish's call can arrive in either order. A stop names the
version it stopped; under the lock M11 asks ``current_published``, and when a newer version is live
the stop changes nothing. Only a definite newer version skips it: any other answer, including M06
being unreachable, applies the stop, because turning triggers off fails safe.

**Enable checks the enabler may run the agent** (oaf-triggers#30), as create checks the creator.

Two cases the suspension flag decides (rule 6, contract section 4):

* a trigger a suspension turned off is **retargeted but stays off** on publish: only reactivation
  turns back on what a suspension turned off;
* a stop **clears** the flag as it turns the trigger off: the stop is the later decision, and a
  reactivation must not switch on a trigger of an agent that has since been stopped.

The response a webhook gives for an agent is the run's final output: that is M9's answer through
``await_trigger_response``, unchanged here.
"""

import uuid
from dataclasses import dataclass
from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m06_agents import AgentVersionRef
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.errors import ApiError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

__all__ = [
    "AGENT_LIFECYCLE_KEY",
    "AGENT_RUN",
    "Agents",
    "Followed",
    "follow_target",
    "count_on",
    "lock_agent",
    "newer_published",
    "require_published",
    "require_runnable",
]

#: M06's action for running an agent (M06 section 3; ``operator``, shareable).
AGENT_RUN = "agent.run"

#: The advisory lock key M11 and M06 share for one agent of the scope's tenant. oaf-api's M06
#: service takes exactly this expression in ``publishAgent``, ``stopAgent`` and ``deleteAgent``;
#: changing it here without changing it there silently ends the serialisation.
AGENT_LIFECYCLE_KEY = (
    "hashtextextended('oaf.agent_lifecycle:' || current_setting('app.tenant_id') || ':' "
    "|| :agent, 0)"
)


class Agents(Protocol):
    """M06's ``current_published``: the agent's live version, ``agent.not_published`` when it is a
    draft or has been stopped. Credential kinds include ``job`` (a firing is a job, R6)."""

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef: ...


def _not_published() -> ApiError:
    return ApiError("trigger.target_not_published", status=409)


async def require_published(
    agents: Agents | None, ctx: TenantContext, target: TriggerTarget
) -> None:
    """Refuse unless ``target`` is the agent's current published version (create and enable)."""
    if agents is None:
        raise _not_published()  # a check that cannot tell must refuse
    try:
        live = await agents.current_published(ctx, target.id)
    except ApiError as exc:
        if exc.code in ("agent.not_published", "agent.not_found"):
            raise _not_published() from None
        raise
    if live.agent_id != target.id or live.version != target.version:
        raise _not_published()


async def newer_published(agents: Agents | None, ctx: TenantContext, target: TriggerTarget) -> bool:
    """Whether a version newer than ``target.version`` is the agent's live one (a late stop).

    Only a definite answer about this agent, naming a higher version, says so. Anything else is
    ``False``, so the stop is applied, because turning triggers off is the side that fails safe:
    not published, not found, an answer about another agent, no M06 wired, and **any failure to
    read the answer at all** (a refusal, a transport error, a timeout, a malformed reply). Only
    cancellation is passed on, so a stopping task still stops.
    """
    if agents is None:
        return False
    try:
        live = await agents.current_published(ctx, target.id)
    except Exception:  # unproven is not newer: the stop applies (see above)
        return False
    return live.agent_id == target.id and live.version > target.version


class Authorizes(Protocol):
    """M01's ``authorize`` (``ports.Identity``)."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...


async def require_runnable(identity: Authorizes, ctx: TenantContext, target: TriggerTarget) -> None:
    """Refuse unless the caller may run ``target``'s agent (M06's ``agent.run`` on it).

    ``auth.forbidden`` and an agent M01 cannot find are both ``trigger.target_not_published``:
    one answer for "not there" and "not yours to run". Any other refusal (a credential kind, M01
    unreachable) is passed on as it is, never turned into a pass.
    """
    try:
        await identity.authorize(ctx, AGENT_RUN, Target(ref=TargetRef(kind="agent", id=target.id)))
    except ApiError as exc:
        if exc.code in ("auth.forbidden", "agent.not_found"):
            raise _not_published() from None
        raise


@dataclass(frozen=True)
class Followed:
    """One trigger ``follow_target`` changed: its enabled flag and version before and after."""

    trigger: uuid.UUID
    was_enabled: bool
    was_version: int
    enabled: bool
    version: int


_LOCK_AGENT = text(f"SELECT pg_advisory_xact_lock({AGENT_LIFECYCLE_KEY})")
_LOCK_AGENT_TRIGGERS = text(
    "SELECT id, enabled, disabled_by_suspension, target_version FROM m11_triggers.triggers "
    "WHERE target_kind = 'agent' AND target_id = :agent ORDER BY id FOR UPDATE"
)
_PUBLISH = text(
    "UPDATE m11_triggers.triggers SET target_version = :version, "
    "enabled = NOT disabled_by_suspension, updated_at = now() "
    "WHERE id = :id"
)
_STOP = text(
    "UPDATE m11_triggers.triggers SET enabled = false, disabled_by_suspension = false, "
    "updated_at = now() WHERE id = :id"
)


_COUNT_ON = text(
    "SELECT count(*) FROM m11_triggers.triggers "
    "WHERE target_kind = 'agent' AND target_id = :agent AND enabled"
)


async def count_on(conn: AsyncConnection, target: TriggerTarget) -> int:
    """How many of the agent's triggers are on (an ignored stop's answer)."""
    return int((await conn.execute(_COUNT_ON, {"agent": target.id})).scalar_one())


async def lock_agent(conn: AsyncConnection, agent_id: str) -> None:
    """Hold the agent's lifecycle lock until the transaction ends (before any trigger row lock).
    Re-entrant: a transaction that already holds it takes it again at once."""
    await conn.execute(_LOCK_AGENT, {"agent": agent_id})


async def follow_target(
    conn: AsyncConnection, target: TriggerTarget, enabled: bool
) -> tuple[list[Followed], int]:
    """Retarget and turn on (publish) or turn off (stop) every trigger of ``target``'s agent.

    Runs inside the caller's scoped transaction. Returns the triggers whose enabled flag or
    version changed, and how many of the agent's triggers are on afterwards. A row nothing would
    change is not written, so a repeated call changes and reports nothing.
    """
    await lock_agent(conn, target.id)
    rows = list((await conn.execute(_LOCK_AGENT_TRIGGERS, {"agent": target.id})).mappings())
    changed: list[Followed] = []
    on = 0
    for row in rows:
        if enabled:
            now_on = not row["disabled_by_suspension"]
            version = target.version
            if row["target_version"] != version or row["enabled"] != now_on:
                await conn.execute(_PUBLISH, {"id": row["id"], "version": version})
        else:
            now_on = False
            version = row["target_version"]
            if row["enabled"] or row["disabled_by_suspension"]:
                await conn.execute(_STOP, {"id": row["id"]})
        on += now_on
        if row["enabled"] != now_on or row["target_version"] != version:
            changed.append(
                Followed(row["id"], row["enabled"], row["target_version"], now_on, version)
            )
    return changed, on
