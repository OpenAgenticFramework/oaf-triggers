# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The trigger administration service: contract M11 section 2's ``Triggers``.

Every operation runs in a transaction scoped to the caller's credential, so **the tenant is the
credential's, never an argument**: row-level security makes another tenant's trigger id name
nothing, and the answer is ``trigger.not_found``, exactly as for an id never issued. A ``file_link``
or a ``job`` credential is refused before any query (only ``session`` and ``api_key`` reach this
service in phase 2), and the walls refuse both again at the database.

**No secret value is stored, returned twice or logged.** A webhook's secret is generated here,
handed to the caller once in ``TriggerSecretIssued`` (a ``SecretStr``) and never kept:

* a **signing secret** goes to M3 (``create_webhook_secret``, purpose ``webhook_signing``,
  bound to the endpoint row's id) and only its ``sec_…`` handle is stored (ruling R24);
* a **header key** is stored as its sha256 only.

A rotation stores a new secret in M3, commits the endpoint row pointing at it, and only then
deletes the old one (or replaces the hash here); the old one stops working once the row commits.

**The test button** (``fire_test``) is one firing through ``oaf.enqueue_trigger_run`` (A14, keyed
on the trigger row and the caller's tenant), whose bound ``job`` credential then starts the run
through ``M09.start_triggered_run`` with the pre-allocated run id -- the same firing path as any
other (contract section 2, the firing sequences). The outcome is recorded on the firing row under
that credential and the credential is revoked before the answer; when M9's answer is lost,
``oaf.firing_outcome`` (A100) revokes every credential of the firing and asks whether the run
committed, so the answer is never a guess.

**Events** go to ``m11_triggers.outbox`` in the transaction of the change (ruling R10); **audit**
goes to M13 after the commit, keyed and retried (P2-G10).

**Agent targets** (phase 3, oaf-triggers#4; ``oaf_triggers.agent_targets``): create and enable
refuse an agent version that is not the agent's live one (``trigger.target_not_published``),
and ``set_triggers_enabled_for`` -- M6's call on publish and stop -- retargets every trigger of the
agent to the new version and turns it on, or turns every one off.

**Workflow targets** (phase 4, oaf-triggers#5; ``oaf_triggers.workflows``): the same checks
against M08, and on publish the version's trigger nodes create, keep or turn off the workflow's
triggers by node id, so a republish keeps a webhook's URL and secret for an unchanged node.

**Email triggers** (phase 4, oaf-triggers#6): ``createTrigger`` with ``EmailSpec``, and an email
trigger node, write an ``email_addresses`` row with a random local part (20 lowercase base32
characters) and the sender allowlist, lowercased; ``updateTrigger`` replaces the allowlist. The
trigger's ``address`` is ``<local part>@in.<mail domain>``, and none while the operator has set no
mail domain (``inbound_email.InboundEmailSettingsService``).

What is not here: a connector watcher whose poller has not landed answers
``trigger.kind_not_available``, and one of a kind this phase rules out answers
``watcher.kind_unavailable`` (``refuse_unserved_watcher``); the schedule, watcher and intake loops
read the rows this service writes.
"""

import asyncio
import hashlib
import json
import logging
import re
import secrets
import uuid
from datetime import UTC, datetime
from typing import Any, NoReturn

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m08_workflows import TriggerNodeSpec
from oaf_kernel.contracts.m09_orchestrator import TriggerLimits
from oaf_kernel.contracts.m11_triggers import (
    MAX_RUNNING_DEFAULT,
    MAX_STARTS_PER_MINUTE_DEFAULT,
    SET_TRIGGERS_OPERATIONS,
    EmailSpec,
    Firing,
    ScheduleSpec,
    Trigger,
    TriggerCreate,
    TriggerFilter,
    TriggerSample,
    TriggerSecretIssued,
    TriggerTarget,
    TriggerUpdate,
    WatcherSpec,
    WebhookSpec,
    next_slot,
    slot_key,
    spec_view_of,
)
from oaf_kernel.contracts.m11_triggers import (
    TriggerLimitsView as LimitsView,
)
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import SecretStr
from sqlalchemy import RowMapping, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_triggers.admin import actions
from oaf_triggers.admin.addresses import check_watcher_url
from oaf_triggers.admin.inbound_email import new_local_part, normalise_allowlist
from oaf_triggers.agent_targets import (
    Agents,
    count_on,
    follow_target,
    lock_agent,
    newer_published,
    require_published,
    require_runnable,
)
from oaf_triggers.ports import Audit, EgressFetch, Identity, Orchestrator, Vault
from oaf_triggers.watchers.connectors import CONNECTORS
from oaf_triggers.watchers.sample import sample_watcher as fetch_sample
from oaf_triggers.workflows import (
    WORKFLOW_PUBLISH,
    Existing,
    Workflows,
    lock_workflow,
    locked_triggers,
    plan_publish,
    read_trigger_nodes,
)
from oaf_triggers.workflows import count_on as workflow_count_on
from oaf_triggers.workflows import newer_published as newer_workflow
from oaf_triggers.workflows import require_published as require_published_workflow
from oaf_triggers.workflows import require_runnable as require_runnable_workflow

__all__ = ["ADMIN_KINDS", "TriggerService"]

logger = logging.getLogger("oaf_triggers.admin")

#: The credential kinds trigger administration admits in phase 2. Section 3 also lists
#: ``delegation`` (an installed template's triggers), which phase 5 brings (oaf-triggers#8).
ADMIN_KINDS = frozenset({"session", "api_key"})
#: The credential kinds ``sample_watcher`` admits (OpenAgenticFramework#612): a person's, or the
#: assistant's run on their behalf, serving M08's ``startWorkflowTestRun`` only.
SAMPLE_KINDS = frozenset({"session", "api_key", "run"})

#: The credential kinds ``set_triggers_enabled_for`` admits (contract M11 section 2): the kinds M6
#: publishes and stops under, ``run`` among them for an assistant's publish (on-behalf-of, R20).
FOLLOW_KINDS = frozenset({"session", "api_key", "delegation", "run"})

#: M6's own action for publish and stop (M06 ``ACTIONS``), asked again here on the agent so the
#: two checks cannot drift apart.
AGENT_PUBLISH = "agent.publish"

#: The public operation a publish's ``set_triggers_enabled_for(enabled=True)`` serves, sent with
#: the check above (``AuthorizeRequest.operation_id``, oaf-kernel#212; OpenAgenticFramework#562).
#: The call comes only from inside that operation, after its commit (M06 ``publishAgent``, M08
#: ``publishWorkflow``), and a ``ContextVar`` does not cross the process boundary, so without it
#: M01 sees no operation and refuses the assistant's run (R12: admitted only while serving one of
#: its ``allowed_operations``, and only the action that operation checks). Nothing is loosened:
#: M01 still requires the operation in the run's recorded list and the user's own standing, and
#: the version must be the live one (``require_published``). A stop sends none: the assistant is
#: never given stop or delete, and every other caller is decided without an operation.
PUBLISH_OPERATION = {"agent": "publishAgent", "workflow": "publishWorkflow"}

#: M08's two trigger operations (OpenAgenticFramework#657), each with the direction it names.
TRIGGER_OPERATIONS = {"startWorkflowTriggers": True, "stopWorkflowTriggers": False}

#: P2-G10: an audit write is retried this many times in all, with this back-off between tries.
AUDIT_ATTEMPTS = 3
AUDIT_BACKOFF_S = (0.05, 0.2)

_DAILY_AT = re.compile(r"[0-2][0-9]:[0-5][0-9]")

_SELECT_TRIGGER = """
SELECT t.id, t.kind, t.target_kind, t.target_id, t.target_version, t.source_node_id, t.enabled,
       t.max_running, t.max_starts_per_minute, t.spec, t.created_at, e.hook_token,
       (e.secret_id IS NOT NULL OR e.header_key_hash IS NOT NULL) AS credential_set,
       a.local_part,
       (SELECT s.mail_domain FROM m11_triggers.inbound_email_settings s) AS mail_domain
  FROM m11_triggers.triggers t
  LEFT JOIN m11_triggers.webhook_endpoints e
    ON e.tenant_id = t.tenant_id AND e.trigger_id = t.id
  LEFT JOIN m11_triggers.email_addresses a
    ON a.tenant_id = t.tenant_id AND a.trigger_id = t.id
"""
_ONE_TRIGGER = text(_SELECT_TRIGGER + " WHERE t.id = :id")
_LOCK_TRIGGER = text(_SELECT_TRIGGER + " WHERE t.id = :id FOR UPDATE OF t")

_INSERT_TRIGGER = text(
    "INSERT INTO m11_triggers.triggers (tenant_id, id, kind, target_kind, target_id, "
    "target_version, max_running, max_starts_per_minute, spec, created_by_kind, created_by_id) "
    "VALUES (:tenant, :id, :kind, :target_kind, :target_id, :target_version, :max_running, "
    ":max_starts_per_minute, CAST(:spec AS jsonb), :by_kind, :by_id)"
)
_INSERT_NODE_TRIGGER = text(
    "INSERT INTO m11_triggers.triggers (tenant_id, id, kind, target_kind, target_id, "
    "target_version, source_node_id, max_running, max_starts_per_minute, spec, created_by_kind, "
    "created_by_id) VALUES (:tenant, :id, :kind, 'workflow', :target_id, :target_version, :node, "
    ":max_running, :max_starts_per_minute, CAST(:spec AS jsonb), :by_kind, :by_id)"
)
_INSERT_ENDPOINT = text(
    "INSERT INTO m11_triggers.webhook_endpoints (tenant_id, id, trigger_id, hook_token, "
    "auth_mode, header_key_hash, secret_id, response_mode, timeout_s) VALUES (:tenant, :id, "
    ":trigger, :token, :auth_mode, :key_hash, :secret_id, :response_mode, :timeout_s)"
)
_INSERT_SCHEDULE = text(
    "INSERT INTO m11_triggers.schedules (tenant_id, trigger_id, cron, every_minutes, daily_at, "
    "time_zone, missed, next_fire_at) VALUES (:tenant, :trigger, :cron, :every_minutes, "
    ":daily_at, :time_zone, :missed, :next_fire_at)"
)
_UPDATE_SCHEDULE = text(
    "UPDATE m11_triggers.schedules SET cron = :cron, every_minutes = :every_minutes, "
    "daily_at = :daily_at, time_zone = :time_zone, missed = :missed, "
    "next_fire_at = :next_fire_at WHERE trigger_id = :trigger"
)
_INSERT_WATCHER = text(
    "INSERT INTO m11_triggers.watchers (tenant_id, trigger_id, source, url, connection_id, "
    "params, interval_s) VALUES (:tenant, :trigger, :source, :url, :connection_id, "
    "CAST(:params AS jsonb), :interval_s)"
)
_INSERT_ADDRESS = text(
    "INSERT INTO m11_triggers.email_addresses (tenant_id, trigger_id, local_part, "
    "sender_allowlist) VALUES (:tenant, :trigger, :local_part, :allowlist)"
)
_UPDATE_ALLOWLIST = text(
    "UPDATE m11_triggers.email_addresses SET sender_allowlist = :allowlist "
    "WHERE trigger_id = :trigger"
)
_INSERT_EVENT = text(
    "INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload) "
    "VALUES (:tenant, :trigger, :type, CAST(:payload AS jsonb))"
)
_LOCK_ENDPOINT = text(
    "SELECT id, auth_mode, secret_id FROM m11_triggers.webhook_endpoints "
    "WHERE trigger_id = :trigger FOR UPDATE"
)
_TEST_RUN = text("SELECT firing_id, run_id, credential FROM oaf.enqueue_trigger_run(:t, :k)")
_RECORD_STARTED = text(
    "UPDATE m11_triggers.trigger_firings SET outcome = 'started', payload = NULL, "
    "updated_at = now() WHERE id = :firing AND outcome = 'pending'"
)
_RECORD_LIMITED = text(
    "UPDATE m11_triggers.trigger_firings SET outcome = 'limited', limit_hit = 'max_running', "
    "payload = NULL, updated_at = now() WHERE id = :firing AND outcome = 'pending'"
)
_REVOKE_OWN = text("SELECT oaf.revoke_current_bound_job_credential()")
_OUTCOME = text("SELECT committed, run_id FROM oaf.firing_outcome(:firing)")


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _trigger_uuid(trigger_id: str) -> uuid.UUID:
    return to_uuid(trigger_id, "trg")


def _not_found() -> NoReturn:
    raise ApiError("trigger.not_found", status=404)


def _invalid(field: str) -> NoReturn:
    raise ApiError("request.validation", status=400, details={"field": field})


def _unavailable_kind() -> NoReturn:
    raise ApiError("trigger.kind_not_available", status=409)


#: Connector-watcher kinds this phase does not have a poller for **by design**, and the reason.
#: ``imap.new_message`` is in M11's type and in the kernel's fake, and P4S-30 says its real poller
#: is not built in phase 4: R8 sends every watcher poll through M10's HTTP egress proxy and no IMAP
#: egress route exists, and M10's ``mail`` broker route does not change that (P4S-42 -- it needs a
#: box and a broker token, and a poll has neither). So this is not "not wired up here yet", which
#: is what ``trigger.kind_not_available`` says; it is a kind the installation cannot have.
UNAVAILABLE_WATCHER_KINDS = frozenset({"imap.new_message"})

#: The connector kinds this service polls (``watchers.connectors.CONNECTORS``, and the two values
#: ``0012``'s check admits). Read from the pollers rather than listed again, so a kind cannot be
#: accepted here with nothing to poll it or polled with nothing accepting it.
SERVED_CONNECTOR_KINDS = frozenset(connector.kind for connector in CONNECTORS)


def watcher_row(spec: WatcherSpec) -> dict[str, Any]:
    """The ``watchers`` columns one spec writes, checked (P4S-30).

    One function for both paths that create a watcher -- ``createTrigger`` and a workflow trigger
    node's publish -- so the two cannot disagree about what a connector watcher's row holds. It
    refuses first (``refuse_unserved_watcher``), so a kind this service does not serve never
    reaches a column.

    ``source`` holds the sample watcher's source or the connector's **kind**, which is what the
    poll loop reads to pick a poller and what ``0012``'s check admits. ``params`` is the kind's own
    parameters and nothing else: never a URL and never a secret.
    """
    refuse_unserved_watcher(spec)
    if isinstance(spec.source, str):
        assert spec.url is not None  # the model requires one of the two, and this is that one
        return {
            "source": spec.source,
            "url": check_watcher_url(spec.url),
            "connection_id": None,
            "params": "{}",
            "interval_s": spec.interval_s,
        }
    # A connector watcher: its connection is the authority for where it polls, so no URL is
    # stored and none is accepted (the model refuses a connector source that names one).
    return {
        "source": spec.source.kind,
        "url": None,
        "connection_id": to_uuid(spec.connection_id or "", "conn"),
        "params": json.dumps(spec.source.params, separators=(",", ":"), sort_keys=True),
        "interval_s": spec.interval_s,
    }


def refuse_unserved_watcher(spec: WatcherSpec) -> None:
    """Refuse a watcher this service cannot serve, with the code that says *why*.

    ``watcher.kind_unavailable`` (400) for a kind P4S-30 rules out for the phase, which is the code
    the kernel's own M11 suite asserts (``test_imap_watcher_refused_until_egress_route_exists``);
    ``trigger.kind_not_available`` (409) for a connector watcher whose poller simply has not landed
    yet. Returns for a watcher this service does serve, so both call sites -- ``createTrigger`` and
    a workflow's trigger node -- ask one question in one place.
    """
    kind = spec.source.kind if not isinstance(spec.source, str) else None
    if kind in UNAVAILABLE_WATCHER_KINDS:
        raise ApiError("watcher.kind_unavailable", status=400)
    if kind is not None:
        if kind not in SERVED_CONNECTOR_KINDS:
            # A kind M11's type carries and this service has no poller for. None today: the type
            # has three, one is ruled out above and the other two are served. Kept because the
            # type is the kernel's and may gain a kind before a poller for it exists here.
            _unavailable_kind()
        return
    if spec.connection_id is not None:
        # A sample-watcher source naming a connection: the sample watcher is credential-free, so
        # the connection would be stored and never used.
        _unavailable_kind()


def _check_set_operation(operation_id: str, target: TriggerTarget, enabled: bool) -> None:
    """``SetTriggersEnabledForRequest.operation_id``: an unknown value is refused, and one whose
    direction or kind of target is not the call's is ``request.validation``."""
    if operation_id not in SET_TRIGGERS_OPERATIONS:
        raise ApiError("auth.forbidden", status=403)
    kind = "agent" if operation_id == PUBLISH_OPERATION["agent"] else "workflow"
    if target.kind != kind or enabled is not TRIGGER_OPERATIONS.get(operation_id, True):
        raise ApiError("request.validation", status=400, details={"field": "operation_id"})


class TriggerService:
    """``Triggers`` over Postgres, M01, M03, M09 and M13."""

    def __init__(
        self,
        *,
        engine: AsyncEngine,
        worker_engine: AsyncEngine,
        identity: Identity,
        vault: Vault,
        orchestrator: Orchestrator,
        audit: Audit,
        public_url: str,
        agents: Agents | None = None,
        workflows: Workflows | None = None,
        egress: EgressFetch | None = None,
    ) -> None:
        self._engine = engine
        # M10, for a watcher's sample (OpenAgenticFramework#612). Without it no sample can be
        # fetched, and saying so is ``platform.unavailable``, never an empty sample.
        self._egress = egress
        self._worker = worker_engine
        self._identity = identity
        self._vault = vault
        self._orchestrator = orchestrator
        self._audit = audit
        # M06, for an agent target's published check. Without it no agent version is published,
        # so every agent trigger is refused: a check that cannot tell must refuse.
        self._agents = agents
        # M08, for a workflow target's published check and its trigger nodes; the same rule.
        self._workflows = workflows
        self._public_url = public_url.rstrip("/")

    # --- checks -------------------------------------------------------------------------------

    @staticmethod
    def _admit(ctx: TenantContext) -> None:
        if ctx.credential not in ADMIN_KINDS:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    async def _authorize(
        self, ctx: TenantContext, action: str, trigger: uuid.UUID | None = None
    ) -> None:
        target = None
        if trigger is not None:
            target = Target(ref=TargetRef(kind="trigger", id=from_uuid(trigger, "trg")))
        await self._identity.authorize(ctx, action, target)

    async def _target_allowed(
        self,
        ctx: TenantContext,
        target: TriggerTarget,
        *,
        published: bool = False,
        runnable: bool = False,
    ) -> None:
        """The target gate: only an admin may name the diagnostic definition (P2-G2); an agent
        must be one the caller may run where ``runnable`` asks (create: the trigger starts it on
        its creator's behalf), and its version the live one where ``published`` asks (create and
        enable, 6.6). Both refusals are ``trigger.target_not_published``."""
        if target.kind == "agent":
            if runnable:
                await require_runnable(self._identity, ctx, target)
            if published:
                await require_published(self._agents, ctx, target)
            return
        if target.kind == "workflow":
            if runnable:
                await require_runnable_workflow(self._identity, ctx, target)
            if published:
                await require_published_workflow(self._workflows, ctx, target)
            return
        if target.kind != "diagnostic":
            _unavailable_kind()
        await self._identity.authorize(ctx, actions.DIAGNOSTIC_ADMIN)

    # --- views --------------------------------------------------------------------------------

    def _view(self, row: RowMapping) -> Trigger:
        token = row["hook_token"]
        local_part, domain = row["local_part"], row["mail_domain"]
        return Trigger(
            id=from_uuid(row["id"], "trg"),
            kind=row["kind"],
            target=TriggerTarget(
                kind=row["target_kind"], id=row["target_id"], version=row["target_version"]
            ),
            enabled=row["enabled"],
            limits=LimitsView(
                max_running=row["max_running"],
                max_starts_per_minute=row["max_starts_per_minute"],
            ),
            spec_view=self._spec_view(row),
            url=None if token is None else f"{self._public_url}/v1/hooks/{token}",
            # Off until the operator sets a mail domain: no domain, no address.
            address=None if local_part is None or domain is None else f"{local_part}@in.{domain}",
            created_at=row["created_at"],
        )

    @staticmethod
    def _spec_view(row: RowMapping) -> dict[str, Any]:
        """The stored spec, and for a webhook what its panel needs (oaf-ui#129): whether a signing
        secret or header key exists yet (``credential_set``; never the value, never its handle),
        and the workflow step it was made from (``source_node_id``), so a published workflow's
        step can show its own webhook. A workflow publish makes a signature webhook with no secret,
        which answers no call until a person makes one (``rotate_webhook_secret``)."""
        view = dict(row["spec"])
        if row["kind"] == "webhook":
            view["credential_set"] = bool(row.get("credential_set"))
        # Every kind's workflow step, not a webhook's only (OpenAgenticFramework#656): the
        # workflow page matches each trigger node to its row by it, and Run now fires that row.
        if row.get("source_node_id") is not None:
            view["source_node_id"] = row["source_node_id"]
        return view

    @staticmethod
    async def _event(
        conn: AsyncConnection,
        tenant: uuid.UUID,
        trigger: uuid.UUID,
        type_: str,
        body: dict[str, Any],
    ) -> None:
        payload = {"trigger_id": from_uuid(trigger, "trg"), **body}
        await conn.execute(
            _INSERT_EVENT,
            {"tenant": tenant, "trigger": trigger, "type": type_, "payload": _json(payload)},
        )

    async def _record_audit(
        self,
        ctx: TenantContext,
        action: str,
        trigger_id: str,
        before: dict[str, Any] | None,
        after: dict[str, Any] | None,
    ) -> None:
        """P2-G10: after the commit, keyed and retried; a write that still fails is logged with
        ids only and the change stands (it has committed)."""
        entry = AuditEntry(
            tenant_id=ctx.tenant_id,
            actor=ctx.actor,
            source=ctx.source,
            action=action,
            target_kind="trigger",
            target_id=trigger_id,
            before=before,
            after=after,
            at=datetime.now(UTC),
            request_id=ctx.request_id,
        )
        key = f"m11.audit.{action}.{trigger_id}.{uuid.uuid4().hex}"
        for attempt in range(AUDIT_ATTEMPTS):
            try:
                await self._audit.record_audit(ctx, entry, key)
                return
            except Exception as exc:  # noqa: BLE001 - every failure is retried, then reported
                if attempt + 1 == AUDIT_ATTEMPTS:
                    logger.warning(
                        "oaf.audit.write_failed action=%s trigger=%s error=%s",
                        action,
                        trigger_id,
                        type(exc).__name__,
                    )
                    return
                await asyncio.sleep(AUDIT_BACKOFF_S[attempt])

    @staticmethod
    def _audit_view(trigger: Trigger) -> dict[str, Any]:
        return trigger.model_dump(mode="json", exclude={"url"})

    # --- spec checks --------------------------------------------------------------------------

    @staticmethod
    def _schedule_row(spec: ScheduleSpec) -> dict[str, Any]:
        if spec.daily_at is not None and not _DAILY_AT.fullmatch(spec.daily_at):
            raise ApiError("trigger.schedule_invalid", status=400)
        # Validates the zone (trigger.time_zone_invalid) and the shape (trigger.schedule_invalid),
        # with the arithmetic the schedule loop and the fake share.
        first = next_slot(spec, datetime.now(UTC))
        return {
            "cron": spec.cron,
            "every_minutes": spec.every_minutes,
            "daily_at": spec.daily_at,
            "time_zone": spec.time_zone,
            "missed": spec.missed,
            "next_fire_at": first,
        }

    # --- Triggers (section 2) -----------------------------------------------------------------

    async def create_trigger(
        self, ctx: TenantContext, req: TriggerCreate
    ) -> tuple[Trigger, TriggerSecretIssued | None]:
        """Create a trigger; a webhook's secret is returned here once and never again."""
        self._admit(ctx)
        await self._authorize(ctx, actions.EDIT)
        await self._target_allowed(ctx, req.target, published=True, runnable=True)
        allowlist = None if req.email is None else self._allowlist(req.email)
        if req.watcher is not None:
            refuse_unserved_watcher(req.watcher)
        schedule = None if req.schedule is None else self._schedule_row(req.schedule)
        watcher = None if req.watcher is None else watcher_row(req.watcher)

        tenant = to_uuid(ctx.tenant_id, "ten")
        trigger = to_uuid(new_id("trg"), "trg")  # uuid7, as every boundary id
        spec = spec_view_of(req)
        if req.email is not None:
            spec = {"sender_allowlist": allowlist}  # as stored: lowercased

        issued_value: str | None = None
        secret_id: str | None = None
        key_hash: str | None = None
        endpoint = uuid.uuid4()
        if req.webhook is not None:
            issued_value = secrets.token_urlsafe(32)
            if req.webhook.auth_mode == "signature":
                meta = await self._vault.create_webhook_secret(
                    ctx,
                    str(endpoint),
                    f"webhook-signing-{endpoint}",
                    self._secret_value(issued_value),
                    description="Webhook signing secret of a trigger",
                )
                secret_id = meta.id
            else:
                key_hash = _sha256(issued_value)

        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                if req.target.kind == "agent":
                    # Serialised with the agent's publish and stop, then checked again: a stop
                    # that ran since the check above has turned the agent's triggers off and
                    # must not miss this one (``agent_targets``).
                    await lock_agent(conn, req.target.id)
                    await require_published(self._agents, ctx, req.target)
                elif req.target.kind == "workflow":
                    # The same serialisation with the workflow's publish and stop.
                    await lock_workflow(conn, req.target.id)
                    await require_published_workflow(self._workflows, ctx, req.target)
                await conn.execute(
                    _INSERT_TRIGGER,
                    {
                        "tenant": tenant,
                        "id": trigger,
                        "kind": req.kind,
                        "target_kind": req.target.kind,
                        "target_id": req.target.id,
                        "target_version": req.target.version,
                        "max_running": req.max_running,
                        "max_starts_per_minute": req.max_starts_per_minute,
                        "spec": _json(spec),
                        "by_kind": ctx.actor.kind,
                        "by_id": ctx.actor.id,
                    },
                )
                if req.webhook is not None:
                    await conn.execute(
                        _INSERT_ENDPOINT,
                        {
                            "tenant": tenant,
                            "id": endpoint,
                            "trigger": trigger,
                            "token": secrets.token_urlsafe(32),
                            "auth_mode": req.webhook.auth_mode,
                            "key_hash": key_hash,
                            "secret_id": secret_id,
                            "response_mode": req.webhook.response_mode,
                            "timeout_s": req.webhook.timeout_s,
                        },
                    )
                elif schedule is not None:
                    await conn.execute(
                        _INSERT_SCHEDULE, {"tenant": tenant, "trigger": trigger, **schedule}
                    )
                elif watcher is not None:
                    await conn.execute(
                        _INSERT_WATCHER, {"tenant": tenant, "trigger": trigger, **watcher}
                    )
                elif req.email is not None:
                    await self._insert_address(conn, tenant, trigger, allowlist)
                row = (await conn.execute(_ONE_TRIGGER, {"id": trigger})).mappings().one()
                view = self._view(row)
                await self._event(
                    conn,
                    tenant,
                    trigger,
                    "trigger.trigger.created",
                    {"kind": view.kind, "target": view.target.model_dump(mode="json")},
                )
        except BaseException:
            if secret_id is not None:
                await self._forget_secret(ctx, str(endpoint), secret_id)
            raise
        await self._record_audit(ctx, "trigger.created", view.id, None, self._audit_view(view))
        issued = None
        if issued_value is not None:
            issued = TriggerSecretIssued(trigger_id=view.id, secret=SecretStr(issued_value))
        return view, issued

    @staticmethod
    def _allowlist(spec: EmailSpec) -> list[str] | None:
        try:
            return normalise_allowlist(spec.sender_allowlist)
        except ValueError:
            _invalid("sender_allowlist")

    @staticmethod
    async def _insert_address(
        conn: AsyncConnection, tenant: uuid.UUID, trigger: uuid.UUID, allowlist: list[str] | None
    ) -> None:
        """The trigger's address: a fresh random local part, unique across the installation."""
        await conn.execute(
            _INSERT_ADDRESS,
            {
                "tenant": tenant,
                "trigger": trigger,
                "local_part": new_local_part(),
                "allowlist": allowlist,
            },
        )

    @staticmethod
    def _secret_value(value: str) -> SecretValue:
        """A signing secret as M3 stores it: one opaque value (kind ``api_key``)."""
        return SecretValue(kind="api_key", fields={"api_key": SecretStr(value)})

    async def _forget_secret(self, ctx: TenantContext, endpoint_id: str, secret_id: str) -> None:
        """Best effort: a secret whose trigger did not commit, or whose trigger is gone. M3 deletes
        it only when it is bound to ``endpoint_id``."""
        try:
            await self._vault.delete_webhook_secret(ctx, endpoint_id, secret_id)
        except Exception as exc:  # noqa: BLE001 - the handle is left for M3's own sweep
            logger.warning("webhook secret not deleted: %s", type(exc).__name__)

    async def get_trigger(self, ctx: TenantContext, trigger_id: str) -> Trigger:
        """One trigger, without its secret."""
        self._admit(ctx)
        trigger = _trigger_uuid(trigger_id)
        await self._authorize(ctx, actions.READ, trigger)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_ONE_TRIGGER, {"id": trigger})).mappings().one_or_none()
        if row is None:
            _not_found()
        return self._view(row)

    async def list_triggers(
        self, ctx: TenantContext, filters: TriggerFilter, page: PageParams
    ) -> Page[Trigger]:
        """Triggers in the tenant, newest first, filterable by kind and target."""
        self._admit(ctx)
        await self._authorize(ctx, actions.READ)
        where: list[str] = []
        params: dict[str, Any] = {"limit": page.limit + 1}
        if filters.kind is not None:
            where.append("t.kind = :kind")
            params["kind"] = filters.kind
        if filters.target_kind is not None:
            where.append("t.target_kind = :target_kind")
            params["target_kind"] = filters.target_kind
        if filters.target_id is not None:
            where.append("t.target_id = :target_id")
            params["target_id"] = filters.target_id
        if page.cursor is not None:
            position = decode_cursor(page.cursor, ctx)
            try:
                params["c_at"] = datetime.fromisoformat(position["c"])
                params["c_id"] = uuid.UUID(hex=position["i"])
            except (KeyError, TypeError, ValueError):
                raise ApiError("request.bad_cursor", status=400) from None
            where.append("(t.created_at, t.id) < (:c_at, :c_id)")
        sql = _SELECT_TRIGGER
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY t.created_at DESC, t.id DESC LIMIT :limit"
        async with scoped_transaction(self._engine, ctx) as conn:
            found = list((await conn.execute(text(sql), params)).mappings())
        more = len(found) > page.limit
        found = found[: page.limit]
        cursor = None
        if more:
            last = found[-1]
            cursor = encode_cursor({"c": last["created_at"].isoformat(), "i": last["id"].hex}, ctx)
        return Page(items=[self._view(r) for r in found], next_cursor=cursor)

    async def update_trigger(
        self, ctx: TenantContext, trigger_id: str, update: TriggerUpdate
    ) -> Trigger:
        """Change limits, schedule, interval or response mode."""
        self._admit(ctx)
        trigger = _trigger_uuid(trigger_id)
        await self._authorize(ctx, actions.EDIT, trigger)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_LOCK_TRIGGER, {"id": trigger})).mappings().one_or_none()
            if row is None:
                _not_found()
            before = self._view(row)
            await self._target_allowed(ctx, before.target)
            kind = row["kind"]
            spec = dict(row["spec"])
            if update.sender_allowlist is not None:
                if kind != "email":
                    _invalid("sender_allowlist")
                allowlist = self._allowlist(EmailSpec(sender_allowlist=update.sender_allowlist))
                spec["sender_allowlist"] = allowlist
                await conn.execute(_UPDATE_ALLOWLIST, {"allowlist": allowlist, "trigger": trigger})
            if update.response_mode is not None:
                if kind != "webhook":
                    _invalid("response_mode")
                spec["response_mode"] = update.response_mode
                await conn.execute(
                    text(
                        "UPDATE m11_triggers.webhook_endpoints SET response_mode = :m "
                        "WHERE trigger_id = :trigger"
                    ),
                    {"m": update.response_mode, "trigger": trigger},
                )
            if update.interval_s is not None:
                if kind != "watcher":
                    _invalid("interval_s")
                spec["interval_s"] = update.interval_s
                await conn.execute(
                    text(
                        "UPDATE m11_triggers.watchers SET interval_s = :i "
                        "WHERE trigger_id = :trigger"
                    ),
                    {"i": update.interval_s, "trigger": trigger},
                )
            if update.schedule is not None:
                if kind != "schedule":
                    _invalid("schedule")
                schedule = self._schedule_row(update.schedule)
                spec = update.schedule.model_dump(mode="json")
                await conn.execute(_UPDATE_SCHEDULE, {"trigger": trigger, **schedule})
            await conn.execute(
                text(
                    "UPDATE m11_triggers.triggers SET max_running = :mr, "
                    "max_starts_per_minute = :mpm, spec = CAST(:spec AS jsonb), "
                    "updated_at = now() WHERE id = :id"
                ),
                {
                    "id": trigger,
                    "mr": update.max_running or row["max_running"],
                    "mpm": update.max_starts_per_minute or row["max_starts_per_minute"],
                    "spec": _json(spec),
                },
            )
            row = (await conn.execute(_ONE_TRIGGER, {"id": trigger})).mappings().one()
            view = self._view(row)
            await self._event(
                conn,
                to_uuid(ctx.tenant_id, "ten"),
                trigger,
                "trigger.trigger.updated",
                {"kind": view.kind, "target": view.target.model_dump(mode="json")},
            )
        await self._record_audit(
            ctx, "trigger.updated", view.id, self._audit_view(before), self._audit_view(view)
        )
        return view

    async def delete_trigger(self, ctx: TenantContext, trigger_id: str) -> None:
        """Delete a trigger: its URL stops answering at once, its signing secret goes from M3."""
        self._admit(ctx)
        trigger = _trigger_uuid(trigger_id)
        await self._authorize(ctx, actions.EDIT, trigger)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_LOCK_TRIGGER, {"id": trigger})).mappings().one_or_none()
            if row is None:
                _not_found()
            before = self._view(row)
            endpoint = (
                (await conn.execute(_LOCK_ENDPOINT, {"trigger": trigger})).mappings().one_or_none()
            )
            await conn.execute(
                text("DELETE FROM m11_triggers.triggers WHERE id = :id"), {"id": trigger}
            )
            await self._event(
                conn,
                to_uuid(ctx.tenant_id, "ten"),
                trigger,
                "trigger.trigger.deleted",
                {"kind": before.kind, "target": before.target.model_dump(mode="json")},
            )
        if endpoint is not None and endpoint["secret_id"] is not None:
            await self._forget_secret(ctx, str(endpoint["id"]), endpoint["secret_id"])
        await self._record_audit(ctx, "trigger.deleted", before.id, self._audit_view(before), None)

    async def set_trigger_enabled(
        self, ctx: TenantContext, trigger_id: str, enabled: bool
    ) -> Trigger:
        """Turn one trigger on or off; a person's decision, so the suspension flag is cleared."""
        self._admit(ctx)
        trigger = _trigger_uuid(trigger_id)
        await self._authorize(ctx, actions.EDIT, trigger)
        async with scoped_transaction(self._engine, ctx) as conn:
            # An agent's lock before the row's, the order publish and stop take them in. A
            # trigger's target kind and id never change, so reading them unlocked is safe.
            found = (await conn.execute(_ONE_TRIGGER, {"id": trigger})).mappings().one_or_none()
            if found is not None and found["target_kind"] == "agent":
                await lock_agent(conn, found["target_id"])
            elif found is not None and found["target_kind"] == "workflow":
                await lock_workflow(conn, found["target_id"])
            row = (await conn.execute(_LOCK_TRIGGER, {"id": trigger})).mappings().one_or_none()
            if row is None:
                _not_found()
            before = self._view(row)
            if enabled:
                # P2-G2 names create, update and enable; turning one off is never refused here.
                # Turning one on is the enabler's decision to start the agent on the trigger's
                # behalf, so the enabler must be able to run it, as the creator had to.
                await self._target_allowed(ctx, before.target, published=True, runnable=True)
            await conn.execute(
                text(
                    "UPDATE m11_triggers.triggers SET enabled = :on, "
                    "disabled_by_suspension = false, updated_at = now() WHERE id = :id"
                ),
                {"id": trigger, "on": enabled},
            )
            row = (await conn.execute(_ONE_TRIGGER, {"id": trigger})).mappings().one()
            view = self._view(row)
            await self._event(
                conn,
                to_uuid(ctx.tenant_id, "ten"),
                trigger,
                "trigger.trigger.enabled" if enabled else "trigger.trigger.disabled",
                {"by": ctx.actor.id},
            )
        await self._record_audit(
            ctx,
            "trigger.enabled" if enabled else "trigger.disabled",
            view.id,
            self._audit_view(before),
            self._audit_view(view),
        )
        return view

    async def rotate_webhook_secret(
        self, ctx: TenantContext, trigger_id: str
    ) -> TriggerSecretIssued:
        """Issue a new signing secret or header key, shown once; the old one stops working."""
        self._admit(ctx)
        trigger = _trigger_uuid(trigger_id)
        await self._authorize(ctx, actions.EDIT, trigger)
        # A signing secret is rotated as **new, commit, retire**: M3 stores a new secret, the
        # endpoint row is committed pointing at its handle, and only then is the old one deleted.
        # A transaction that fails at any point, its commit included, deletes the new secret and
        # leaves the row on the old handle, which still verifies; the caller gets an error, never
        # a secret that does not work.
        created: str | None = None
        retired: str | None = None
        bound_to = ""  # the endpoint both handles are bound to, set before either is
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                row = (await conn.execute(_LOCK_TRIGGER, {"id": trigger})).mappings().one_or_none()
                if row is None:
                    _not_found()
                # A new secret is the capability to fire the trigger, so it needs what firing it
                # needs: the same target gate as create, update, enable and the test button.
                await self._target_allowed(ctx, self._view(row).target)
                value = secrets.token_urlsafe(32)
                endpoint = (
                    (await conn.execute(_LOCK_ENDPOINT, {"trigger": trigger}))
                    .mappings()
                    .one_or_none()
                )
                if row["kind"] != "webhook" or endpoint is None:
                    raise ApiError("trigger.no_secret", status=409)
                if endpoint["auth_mode"] == "header_key":
                    await conn.execute(
                        text(
                            "UPDATE m11_triggers.webhook_endpoints SET header_key_hash = :h "
                            "WHERE id = :id"
                        ),
                        {"h": _sha256(value), "id": endpoint["id"]},
                    )
                else:
                    # A webhook with no secret yet (one a workflow publish created) gets its first
                    # the same way, with nothing to retire.
                    meta = await self._vault.create_webhook_secret(
                        ctx,
                        str(endpoint["id"]),
                        f"webhook-signing-{endpoint['id']}-{secrets.token_hex(4)}",
                        self._secret_value(value),
                        description="Webhook signing secret of a trigger",
                    )
                    bound_to = str(endpoint["id"])
                    created = meta.id
                    retired = endpoint["secret_id"]
                    await conn.execute(
                        text(
                            "UPDATE m11_triggers.webhook_endpoints SET secret_id = :s "
                            "WHERE id = :id"
                        ),
                        {"s": created, "id": endpoint["id"]},
                    )
                await self._event(
                    conn, to_uuid(ctx.tenant_id, "ten"), trigger, "trigger.secret.rotated", {}
                )
        except BaseException:
            if created is not None:
                await self._forget_secret(ctx, bound_to, created)
            raise
        if retired is not None:
            await self._forget_secret(ctx, bound_to, retired)
        public_id = from_uuid(trigger, "trg")
        await self._record_audit(ctx, "trigger.secret_rotated", public_id, None, None)
        return TriggerSecretIssued(trigger_id=public_id, secret=SecretStr(value))

    async def set_triggers_enabled_for(
        self,
        ctx: TenantContext,
        target: TriggerTarget,
        enabled: bool,
        *,
        operation_id: str | None = None,
    ) -> int:
        """M6's call on an agent's publish (``enabled``) and stop: every trigger of the agent is
        retargeted to ``target.version`` and turned on, or turned off. Returns how many are on.

        On publish ``target.version`` must be the agent's current published version, read under
        the agent's lifecycle lock (``agent_targets``); otherwise ``trigger.target_not_published``
        and no trigger changes.

        On stop ``target.version`` is the version that was stopped. A stop is ignored when a newer
        version is live by the time it arrives (read under the same lock): a stop call that lost
        the race to a later publish must not turn that publish's triggers off.

        Each trigger that changed gets its events in the same transaction and its audit entry
        after the commit, as a person's change to it would. A workflow target also creates and
        turns off triggers from the version's trigger nodes (``_follow_workflow``).

        ``operation_id`` (M11 *Amendments (2026-11-28, OpenAgenticFramework#657)*): the public
        operation the caller serves. A publish's own names change nothing here; with one of
        ``TRIGGER_OPERATIONS`` the target must be the live version in both directions.
        """
        if ctx.credential not in FOLLOW_KINDS:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        if operation_id is not None:
            _check_set_operation(operation_id, target, enabled)
        if target.kind == "workflow":
            trigger_operation = operation_id if operation_id in TRIGGER_OPERATIONS else None
            return await self._follow_workflow(ctx, target, enabled, trigger_operation)
        if target.kind != "agent":
            _unavailable_kind()  # the diagnostic target has no publish
        await self._identity.authorize(
            ctx,
            AGENT_PUBLISH,
            Target(ref=TargetRef(kind="agent", id=target.id)),
            operation_id=PUBLISH_OPERATION["agent"] if enabled else None,
        )
        tenant = to_uuid(ctx.tenant_id, "ten")
        async with scoped_transaction(self._engine, ctx) as conn:
            # The agent's lifecycle lock first, then the live version read under it: a publish
            # or stop that committed after this call was made has already moved the agent, and a
            # stale publish call (the agent stopped, deleted, or republished since) must not
            # turn its triggers on or pin them to a replaced version. It changes nothing.
            await lock_agent(conn, target.id)
            if enabled:
                await require_published(self._agents, ctx, target)
            elif await newer_published(self._agents, ctx, target):
                # A late stop: a version newer than the one stopped is live, so its publish has
                # already turned these triggers on for it. Nothing changes; report what is on.
                return await count_on(conn, target)
            changed, on = await follow_target(conn, target, enabled)
            views: list[tuple[Trigger, Trigger]] = []
            for item in changed:
                row = (await conn.execute(_ONE_TRIGGER, {"id": item.trigger})).mappings().one()
                after = self._view(row)
                before = after.model_copy(
                    update={
                        "enabled": item.was_enabled,
                        "target": after.target.model_copy(update={"version": item.was_version}),
                    }
                )
                views.append((before, after))
                if item.version != item.was_version:
                    await self._event(
                        conn,
                        tenant,
                        item.trigger,
                        "trigger.trigger.updated",
                        {"kind": after.kind, "target": after.target.model_dump(mode="json")},
                    )
                if item.enabled != item.was_enabled:
                    await self._event(
                        conn,
                        tenant,
                        item.trigger,
                        "trigger.trigger.enabled" if item.enabled else "trigger.trigger.disabled",
                        {"by": ctx.actor.id},
                    )
        for before, after in views:
            action = "trigger.updated"
            if after.enabled != before.enabled:
                action = "trigger.enabled" if after.enabled else "trigger.disabled"
            await self._record_audit(
                ctx, action, after.id, self._audit_view(before), self._audit_view(after)
            )
        return on

    # --- workflow targets (oaf-triggers#5) ----------------------------------------------------

    def _node_rows(self, node: TriggerNodeSpec) -> dict[str, Any]:
        """Check one trigger node's spec as ``createTrigger`` checks a request's, before anything
        is written: what its child row needs, or the refusal, naming the node."""
        try:
            if node.kind == "email":
                assert isinstance(node.spec, EmailSpec)
                return {"allowlist": self._allowlist(node.spec)}
            if node.kind == "schedule":
                assert isinstance(node.spec, ScheduleSpec)
                return self._schedule_row(node.spec)
            if node.kind == "watcher":
                spec = node.spec
                assert isinstance(spec, WatcherSpec)
                return watcher_row(spec)
            return {}
        except ApiError as exc:
            details = {**(exc.details or {}), "node_id": node.node_id}
            raise ApiError(exc.code, status=exc.status, details=details) from None

    async def _one_view(self, conn: AsyncConnection, trigger: uuid.UUID) -> Trigger:
        return self._view((await conn.execute(_ONE_TRIGGER, {"id": trigger})).mappings().one())

    async def _create_from_node(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        tenant: uuid.UUID,
        target: TriggerTarget,
        node: TriggerNodeSpec,
        prepared: dict[str, Any],
    ) -> Trigger:
        """A new trigger for a trigger node: on, default limits, and a webhook without a secret."""
        trigger = to_uuid(new_id("trg"), "trg")
        await conn.execute(
            _INSERT_NODE_TRIGGER,
            {
                "tenant": tenant,
                "id": trigger,
                "kind": node.kind,
                "target_id": target.id,
                "target_version": target.version,
                "node": node.node_id,
                "max_running": MAX_RUNNING_DEFAULT,
                "max_starts_per_minute": MAX_STARTS_PER_MINUTE_DEFAULT,
                "spec": _json(node.spec.model_dump(mode="json")),
                "by_kind": ctx.actor.kind,
                "by_id": ctx.actor.id,
            },
        )
        spec = node.spec
        if isinstance(spec, WebhookSpec):
            # No secret: the endpoint resolves to nothing until rotateTriggerSecret issues one.
            await conn.execute(
                _INSERT_ENDPOINT,
                {
                    "tenant": tenant,
                    "id": uuid.uuid4(),
                    "trigger": trigger,
                    "token": secrets.token_urlsafe(32),
                    "auth_mode": spec.auth_mode,
                    "key_hash": None,
                    "secret_id": None,
                    "response_mode": spec.response_mode,
                    "timeout_s": spec.timeout_s,
                },
            )
        elif isinstance(spec, ScheduleSpec):
            await conn.execute(_INSERT_SCHEDULE, {"tenant": tenant, "trigger": trigger, **prepared})
        elif isinstance(spec, WatcherSpec):
            await conn.execute(
                _INSERT_WATCHER, {"tenant": tenant, "trigger": trigger, **watcher_row(spec)}
            )
        elif isinstance(spec, EmailSpec):
            await self._insert_address(conn, tenant, trigger, prepared["allowlist"])
        view = await self._one_view(conn, trigger)
        await self._event(
            conn,
            tenant,
            trigger,
            "trigger.trigger.created",
            {"kind": view.kind, "target": view.target.model_dump(mode="json")},
        )
        return view

    @staticmethod
    async def _respec(
        conn: AsyncConnection,
        row: Existing,
        node: TriggerNodeSpec,
        prepared: dict[str, Any],
        retired: list[tuple[str, str]],
    ) -> None:
        """Write a kept node's changed spec onto its trigger's own rows. The URL token, and a
        secret that still fits the auth mode, are never touched."""
        spec = node.spec
        if isinstance(spec, WebhookSpec):
            endpoint = (
                (await conn.execute(_LOCK_ENDPOINT, {"trigger": row.id})).mappings().one_or_none()
            )
            if endpoint is None:
                return
            if endpoint["auth_mode"] != spec.auth_mode:
                # The old secret cannot verify the new mode: the webhook refuses until rotated.
                if endpoint["secret_id"] is not None:
                    retired.append((str(endpoint["id"]), endpoint["secret_id"]))
                await conn.execute(
                    text(
                        "UPDATE m11_triggers.webhook_endpoints SET auth_mode = :m, "
                        "header_key_hash = NULL, secret_id = NULL WHERE id = :id"
                    ),
                    {"m": spec.auth_mode, "id": endpoint["id"]},
                )
            await conn.execute(
                text(
                    "UPDATE m11_triggers.webhook_endpoints SET response_mode = :r, "
                    "timeout_s = :t WHERE id = :id"
                ),
                {"r": spec.response_mode, "t": spec.timeout_s, "id": endpoint["id"]},
            )
        elif isinstance(spec, ScheduleSpec):
            await conn.execute(_UPDATE_SCHEDULE, {"trigger": row.id, **prepared})
        elif isinstance(spec, WatcherSpec):
            await conn.execute(
                text(
                    "UPDATE m11_triggers.watchers SET source = :s, url = :u, interval_s = :i "
                    "WHERE trigger_id = :trigger"
                ),
                {"s": spec.source, "u": prepared["url"], "i": spec.interval_s, "trigger": row.id},
            )
        elif isinstance(spec, EmailSpec):
            # The address is kept; only the allowlist follows the node.
            await conn.execute(
                _UPDATE_ALLOWLIST, {"allowlist": prepared["allowlist"], "trigger": row.id}
            )

    async def _follow_workflow(
        self,
        ctx: TenantContext,
        target: TriggerTarget,
        enabled: bool,
        trigger_operation: str | None = None,
    ) -> int:
        """M8's call on a workflow's publish (``enabled``) and stop (``oaf_triggers.workflows``).

        ``trigger_operation`` is M8's start or stop of a live version's triggers
        (OpenAgenticFramework#657): every check names it, the live version is required in both
        directions under the lifecycle lock -- a read that cannot be made refuses, where a stop of
        the workflow applies -- and a start that cannot set every trigger up changes nothing."""
        follow = trigger_operation or (PUBLISH_OPERATION["workflow"] if enabled else None)
        await self._identity.authorize(
            ctx,
            WORKFLOW_PUBLISH,
            Target(ref=TargetRef(kind="workflow", id=target.id)),
            operation_id=follow,
        )
        tenant = to_uuid(ctx.tenant_id, "ten")
        created: list[Trigger] = []
        changes: list[tuple[Trigger, Trigger]] = []
        retired: list[tuple[str, str]] = []
        refused: Exception | None = None
        async with scoped_transaction(self._engine, ctx) as conn:
            await lock_workflow(conn, target.id)
            nodes: list[TriggerNodeSpec] = []
            prepared: dict[str, dict[str, Any]] = {}
            if enabled or trigger_operation is not None:
                # A stale call (this version is not the live one) is refused and changes nothing.
                # Both reads name the operation this follow serves (OpenAgenticFramework#562), as
                # the M1 check above does: M08 decides them as that one, live version only.
                try:
                    await require_published_workflow(
                        self._workflows, ctx, target, operation_id=follow
                    )
                except Exception as exc:  # noqa: BLE001 - every failed read is a refusal
                    if trigger_operation is None:
                        raise
                    # A version that cannot be proven live is not: nothing changes. Logged, since
                    # the answer alone cannot tell a moved version from an M08 that is away.
                    if not (
                        isinstance(exc, ApiError) and exc.code == "trigger.target_not_published"
                    ):
                        logger.warning(
                            "%s: the live version could not be read (%s)",
                            trigger_operation,
                            exc.code if isinstance(exc, ApiError) else type(exc).__name__,
                        )
                    raise ApiError("trigger.target_not_published", status=409) from None
            if enabled:
                try:
                    nodes = await read_trigger_nodes(
                        self._workflows, ctx, target, operation_id=follow
                    )
                    # Every node is checked before any row is written.
                    prepared = {node.node_id: self._node_rows(node) for node in nodes}
                except Exception as exc:  # noqa: BLE001 - re-raised after the commit below
                    if trigger_operation is not None:
                        # The same version is live before and after a start: what runs keeps
                        # running, and nothing of a start that cannot be whole is written.
                        raise
                    # This version IS live and its triggers cannot be set up: fail closed. Every
                    # trigger of the workflow goes off in this transaction, so the previous
                    # version's triggers cannot fire for a version that is no longer live, and
                    # nothing fires until a publish M11 accepts.
                    refused = exc
            elif trigger_operation is None and await newer_workflow(self._workflows, ctx, target):
                return await workflow_count_on(conn, target.id)
            rows = await locked_triggers(conn, target.id)

            async def turn(row: Existing, sql: str, params: dict[str, Any]) -> None:
                before = await self._one_view(conn, row.id)
                await conn.execute(text(sql), {"id": row.id, **params})
                after = await self._one_view(conn, row.id)
                if after == before:
                    return
                changes.append((before, after))
                if after.target != before.target or after.spec_view != before.spec_view:
                    await self._event(
                        conn,
                        tenant,
                        row.id,
                        "trigger.trigger.updated",
                        {"kind": after.kind, "target": after.target.model_dump(mode="json")},
                    )
                if after.enabled != before.enabled:
                    await self._event(
                        conn,
                        tenant,
                        row.id,
                        "trigger.trigger.enabled" if after.enabled else "trigger.trigger.disabled",
                        {"by": ctx.actor.id},
                    )

            off = (
                "UPDATE m11_triggers.triggers SET enabled = false, disabled_by_suspension = false, "
                "updated_at = now() WHERE id = :id"
            )
            if not enabled or refused is not None:
                for row in rows:
                    if row.enabled or row.disabled_by_suspension:
                        await turn(row, off, {})
            else:
                plan = plan_publish(rows, nodes)
                for row, node in plan.keep:
                    spec = row.spec if node is None else node.spec.model_dump(mode="json")
                    if node is not None and spec != row.spec:
                        await self._respec(conn, row, node, prepared[node.node_id], retired)
                    await turn(
                        row,
                        "UPDATE m11_triggers.triggers SET target_version = :v, "
                        "enabled = NOT disabled_by_suspension, spec = CAST(:spec AS jsonb), "
                        "updated_at = now() WHERE id = :id",
                        {"v": target.version, "spec": _json(spec)},
                    )
                for row in plan.drop:
                    if row.enabled or row.disabled_by_suspension:
                        await turn(row, off, {})
                for node in plan.create:
                    created.append(
                        await self._create_from_node(
                            conn, ctx, tenant, target, node, prepared[node.node_id]
                        )
                    )
            on = await workflow_count_on(conn, target.id)
        for view in created:
            await self._record_audit(ctx, "trigger.created", view.id, None, self._audit_view(view))
        for before, after in changes:
            action = "trigger.updated"
            if after.enabled != before.enabled:
                action = "trigger.enabled" if after.enabled else "trigger.disabled"
            await self._record_audit(
                ctx, action, after.id, self._audit_view(before), self._audit_view(after)
            )
        for endpoint_id, secret_id in retired:
            await self._forget_secret(ctx, endpoint_id, secret_id)
        if refused is not None:
            raise refused
        return on

    # --- the test button ----------------------------------------------------------------------

    async def sample_watcher(self, ctx: TenantContext, spec: WatcherSpec) -> TriggerSample:
        """One fetch of a watcher's source under the caller's credential, the newest item; no
        firing, no run, no ``watcher_seen`` write (OpenAgenticFramework#612). M08 has already
        checked that the caller may test the workflow whose node ``spec`` is."""
        if ctx.credential not in SAMPLE_KINDS:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        if self._egress is None:
            raise ApiError("platform.unavailable", status=503)
        return await fetch_sample(self._egress, ctx, spec)

    async def _own_sample(self, ctx: TenantContext, row: RowMapping) -> dict[str, Any]:
        """``fire_test``'s input when none is given (M11 amendment 2026-11-28, point 2): a feed's
        newest item, a schedule's current minute, else ``trigger.input_required``."""
        if row["kind"] == "schedule":
            minute = datetime.now(UTC).replace(second=0, microsecond=0)
            return {"slot": slot_key(minute)}
        if row["kind"] == "watcher":
            try:
                spec = WatcherSpec.model_validate(dict(row["spec"]))
            except ValueError:
                spec = None
            if spec is not None and isinstance(spec.source, str):
                if self._egress is None:
                    raise ApiError("platform.unavailable", status=503)
                return (await fetch_sample(self._egress, ctx, spec)).item
        # A webhook, an email or a connector watcher: the caller sends the payload.
        raise ApiError("trigger.input_required", status=422)

    async def fire_test(
        self, ctx: TenantContext, trigger_id: str, input: dict[str, Any] | None = None
    ) -> str:
        """One firing through A14 and the firing's own credential; returns the run id.

        With no ``input`` ("Run now", OpenAgenticFramework#614) the trigger's own sample is
        fetched first, under the caller's credential and before any firing exists: a failed
        fetch creates nothing. The item is not recorded as seen, so the poller still starts its
        own run for it.

        Opens transactions under three credentials in turn -- the caller's, the firing's, and
        (when M9's answer is lost) none -- so it must be called with no credential bound to the
        call context, which is how the route calls it.
        """
        self._admit(ctx)
        trigger = _trigger_uuid(trigger_id)
        await self._authorize(ctx, actions.TEST, trigger)
        # The key space is the test button's own (source 'test'), and the firing key M9 sees
        # carries the source too, so no delivery key can name this start.
        test_key = f"t{secrets.token_hex(16)}"
        if input is None:
            async with scoped_transaction(self._engine, ctx) as conn:
                found = (await conn.execute(_ONE_TRIGGER, {"id": trigger})).mappings().one_or_none()
            if found is None:
                _not_found()
            # A person's start: a stopped trigger still runs once (OpenAgenticFramework#656); a
            # trigger the suspension turned off is refused by A14 below before any firing exists.
            input = await self._own_sample(ctx, found)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_ONE_TRIGGER, {"id": trigger})).mappings().one_or_none()
            if row is None:
                _not_found()
            # A stopped trigger runs once only while its target is still live: a person who
            # stopped the trigger can Run now, but an agent or workflow that was itself stopped
            # (which turns its triggers off) starts nothing (OpenAgenticFramework#656).
            stopped = not row["enabled"]
            try:
                await self._target_allowed(ctx, self._view(row).target, published=stopped)
            except ApiError as exc:
                if stopped and exc.code == "trigger.target_not_published":
                    raise ApiError("trigger.disabled", status=409) from None
                raise
            try:
                firing = (await conn.execute(_TEST_RUN, {"t": trigger, "k": test_key})).one()
            except DBAPIError as exc:
                code = getattr(getattr(exc.orig, "diag", None), "message_primary", None)
                if code == "trigger.not_found":
                    _not_found()
                if code == "trigger.disabled":
                    raise ApiError("trigger.disabled", status=409) from None
                raise
            limits = TriggerLimits(
                max_running=row["max_running"], max_starts_per_minute=row["max_starts_per_minute"]
            )
        firing_id, run_uuid, bearer = firing
        pinned = self._view(row).target
        job = TenantContext(
            tenant_id=ctx.tenant_id,
            actor=Actor(kind="job", id=from_uuid(firing_id, "frg")),
            credential="job",
            credential_hash=SecretStr(_sha256(bearer)),
            source="system",
            request_id=ctx.request_id,
        )
        del bearer
        run_id = from_uuid(run_uuid, "run")
        firing_key = f"test:{test_key}"
        try:
            await self._orchestrator.start_triggered_run(
                job,
                from_uuid(trigger, "trg"),
                firing_key,
                input,
                limits,
                run_id,
                pinned,
                row["source_node_id"],
            )
        except ApiError as exc:
            if exc.code == "run.trigger_limit_reached":
                await self._finish_firing(job, trigger, firing_id, firing_key, run_id, False)
                raise
            if await self._outcome(firing_id):
                return run_id
            raise
        except Exception:
            # M9's answer is lost: revoke every credential of the firing, then ask (A100).
            if await self._outcome(firing_id):
                return run_id
            raise ApiError("platform.unavailable", status=503) from None
        await self._finish_firing(job, trigger, firing_id, firing_key, run_id, True)
        return run_id

    async def _finish_firing(
        self,
        job: TenantContext,
        trigger: uuid.UUID,
        firing_id: uuid.UUID,
        firing_key: str,
        run_id: str,
        started: bool,
    ) -> None:
        """Record the outcome on the firing row under its own credential, then revoke it.

        The credential is revoked on **every** exit, a failed record included: it must never
        outlive the handler's answer. A record that fails is left to A100, which revokes every
        credential of the firing again and records the outcome from M9's own answer.
        """
        tenant = to_uuid(job.tenant_id, "ten")
        recorded = False
        try:
            async with scoped_transaction(self._worker, job) as conn:
                if started:
                    await conn.execute(_RECORD_STARTED, {"firing": firing_id})
                    await self._event(
                        conn,
                        tenant,
                        trigger,
                        "trigger.trigger.fired",
                        {"firing_key": firing_key, "run_id": run_id},
                    )
                else:
                    await conn.execute(_RECORD_LIMITED, {"firing": firing_id})
                    await self._event(
                        conn,
                        tenant,
                        trigger,
                        "trigger.trigger.limited",
                        {"firing_key": firing_key, "limit": "max_running"},
                    )
            recorded = True
        except Exception as exc:  # noqa: BLE001 - recorded below by A100 instead
            logger.warning("firing outcome not recorded: %s", type(exc).__name__)
        finally:
            try:
                async with scoped_transaction(self._engine, job) as conn:
                    await conn.execute(_REVOKE_OWN)
            except Exception as exc:  # noqa: BLE001 - A100 below revokes every credential
                logger.warning("firing credential not revoked: %s", type(exc).__name__)
                recorded = False
        if not recorded:
            await self._outcome(firing_id)

    async def _outcome(self, firing_id: uuid.UUID) -> bool:
        """A100 with no credential: revoke, ask M9, record; ``True`` when the run committed."""
        async with no_tenant_transaction(self._worker) as conn:
            found = (await conn.execute(_OUTCOME, {"firing": firing_id})).one_or_none()
        return bool(found is not None and found[0])

    # --- the firing history (section 3's listTriggerFirings) -----------------------------------

    async def list_trigger_firings(
        self, ctx: TenantContext, trigger_id: str, page: PageParams
    ) -> Page[Firing]:
        """One trigger's firings, newest first: never the payload, never a credential."""
        self._admit(ctx)
        trigger = _trigger_uuid(trigger_id)
        await self._authorize(ctx, actions.READ, trigger)
        params: dict[str, Any] = {"trigger": trigger, "limit": page.limit + 1}
        sql = (
            "SELECT id, trigger_id, firing_key, run_id, outcome, slot, created_at "
            "FROM m11_triggers.trigger_firings WHERE trigger_id = :trigger"
        )
        if page.cursor is not None:
            position = decode_cursor(page.cursor, ctx)
            try:
                params["c_at"] = datetime.fromisoformat(position["c"])
                params["c_id"] = uuid.UUID(hex=position["i"])
            except (KeyError, TypeError, ValueError):
                raise ApiError("request.bad_cursor", status=400) from None
            sql += " AND (created_at, id) < (:c_at, :c_id)"
        sql += " ORDER BY created_at DESC, id DESC LIMIT :limit"
        async with scoped_transaction(self._engine, ctx) as conn:
            exists = (
                await conn.execute(
                    text("SELECT 1 FROM m11_triggers.triggers WHERE id = :id"), {"id": trigger}
                )
            ).one_or_none()
            if exists is None:
                _not_found()
            found = list((await conn.execute(text(sql), params)).mappings())
        more = len(found) > page.limit
        found = found[: page.limit]
        cursor = None
        if more:
            last = found[-1]
            cursor = encode_cursor({"c": last["created_at"].isoformat(), "i": last["id"].hex}, ctx)
        items = [
            Firing(
                id=from_uuid(r["id"], "frg"),
                trigger_id=from_uuid(r["trigger_id"], "trg"),
                firing_key=r["firing_key"],
                run_id=from_uuid(r["run_id"], "run"),
                outcome=r["outcome"],
                slot=r["slot"],
                created_at=r["created_at"],
            )
            for r in found
        ]
        return Page(items=items, next_cursor=cursor)
