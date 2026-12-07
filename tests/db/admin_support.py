# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Stand-ins and wiring for the administration service's database tests.

The service talks to four other modules. Each stand-in here records what it was asked and can be
told to refuse, so a test can say both what happened and what did not:

* ``Identity`` -- M01's ``authorize``: admits everything unless told to refuse an action.
* ``Vault`` -- M3's side of R24. It holds the secret values (that is M3's job), by ``sec_…``
  handle, with the purpose and ``bound_ref`` each was stored with. The service under test must
  never hold one.
* ``Orchestrator`` -- M09's ``start_triggered_run`` and ``await_trigger_response``. Before
  answering either it checks, as the superuser, that the credential it was handed is a **live**
  ``job`` credential bound to a firing of that trigger: the commit check M9 makes, so a start under
  an invented or revoked credential fails here as it would there.
* ``Audit`` -- M13's ``record_audit``.
* ``Agents`` -- M06's ``current_published``: the live version the test set for an agent of a
  tenant, or ``agent.not_published``. It records the credential each check ran under.
* ``Workflows`` -- M08's ``current_published`` and ``trigger_nodes``: the versions the test
  published for a workflow of a tenant, each with its trigger nodes (the kernel's
  ``TriggerNodeSpec``), and M08's own refusals otherwise.
"""

import hashlib
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

import psycopg
import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import Target
from oaf_kernel.contracts.m03_vault import SecretMeta, SecretValue
from oaf_kernel.contracts.m06_agents import AgentVersionRef
from oaf_kernel.contracts.m08_workflows import TriggerNodeSpec, WorkflowVersionRef
from oaf_kernel.contracts.m09_orchestrator import (
    TriggeredRunRef,
    TriggerLimits,
    TriggerResponse,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import create_engine
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from pydantic import SecretStr
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_triggers.admin.service import TriggerService
from tests.dbfixtures import Credential, Rows, require_database

PUBLIC_URL = "https://api.planted.invalid"


class Identity:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str | None]] = []
        self.refuse: set[str] = set()
        # (action, target id) pairs refused for that one target only.
        self.refuse_on: set[tuple[str, str]] = set()

    async def authorize(
        self,
        ctx: TenantContext,
        action: str,
        target: Target | None = None,
        *,
        operation_id: str | None = None,
    ) -> None:
        on = None if target is None else target.ref.id
        self.calls.append((ctx.tenant_id, action, on))
        if action in self.refuse or (on is not None and (action, on) in self.refuse_on):
            raise ApiError("auth.forbidden", status=403)


@dataclass
class StoredSecret:
    tenant: str
    name: str
    purpose: str
    bound_ref: str | None
    value: str


class Vault:
    def __init__(self) -> None:
        self.secrets: dict[str, StoredSecret] = {}
        self.deleted: list[str] = []
        self.replaced: list[str] = []
        self.fail_create = False

    @staticmethod
    def _meta(handle: str, name: str) -> SecretMeta:
        from datetime import UTC, datetime

        return SecretMeta(
            id=handle,
            name=name,
            kind="api_key",
            description=None,
            created_by="usr_planted",
            created_at=datetime.now(UTC),
            last_used_at=None,
            last_rotated_at=None,
        )

    async def create_webhook_secret(
        self,
        ctx: TenantContext,
        endpoint_id: str,
        name: str,
        value: SecretValue,
        description: str | None = None,
    ) -> SecretMeta:
        if self.fail_create:
            raise ApiError("vault.unavailable", status=503)
        handle = new_id("sec")
        plain = value.fields["api_key"].get_secret_value()
        self.secrets[handle] = StoredSecret(
            ctx.tenant_id, name, "webhook_signing", endpoint_id, plain
        )
        return self._meta(handle, name)

    def _bound(self, ctx: TenantContext, endpoint_id: str, secret_id: str) -> StoredSecret:
        """What M3 finds for a handle: the caller's tenant's, bound to that endpoint, or nothing."""
        stored = self.secrets.get(secret_id)
        if stored is None or stored.tenant != ctx.tenant_id or stored.bound_ref != endpoint_id:
            raise ApiError("vault.secret_not_found", status=404)
        return stored

    async def replace_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        stored = self._bound(ctx, endpoint_id, secret_id)
        stored.value = value.fields["api_key"].get_secret_value()
        self.replaced.append(secret_id)
        return self._meta(secret_id, stored.name)

    def verifies(self, handle: str, value: str) -> bool:
        """What M3's ``verify_webhook_signature`` decides by handle: the handle still exists
        and holds this value."""
        stored = self.secrets.get(handle)
        return stored is not None and stored.value == value

    async def delete_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str
    ) -> None:
        self._bound(ctx, endpoint_id, secret_id)
        del self.secrets[secret_id]
        self.deleted.append(secret_id)


@dataclass
class Start:
    ctx: TenantContext
    trigger_id: str
    firing_key: str
    input: dict[str, Any]
    limits: TriggerLimits
    run_id: str
    credential_live: bool
    target: TriggerTarget
    source_node_id: str | None = None


def pinned_target(su: psycopg.Connection, trigger_id: str) -> TriggerTarget | None:
    """What the trigger's row pins now: the target M9 checks a start against (oaf-kernel#216,
    through ``oaf.bound_trigger_target()``). None when the row is gone."""
    row = su.execute(
        "SELECT target_kind, target_id, target_version FROM m11_triggers.triggers WHERE id = %s",
        (to_uuid(trigger_id, "trg"),),
    ).fetchone()
    return None if row is None else TriggerTarget(kind=row[0], id=row[1], version=row[2])


def pinned_node(su: psycopg.Connection, trigger_id: str) -> str | None:
    """The trigger row's ``source_node_id``: the node M9 checks a start against and starts the
    run at (oaf-orchestrator#104, through ``oaf.bound_trigger_target()``)."""
    row = su.execute(
        "SELECT source_node_id FROM m11_triggers.triggers WHERE id = %s",
        (to_uuid(trigger_id, "trg"),),
    ).fetchone()
    return None if row is None else row[0]


def plant_node(su: psycopg.Connection, trigger: uuid.UUID, node_id: str | None) -> None:
    """The trigger now belongs to the workflow trigger node ``node_id`` (planted, as a publish
    writes it)."""
    su.execute(
        "UPDATE m11_triggers.triggers SET source_node_id = %s WHERE id = %s", (node_id, trigger)
    )


#: A pin no test trigger has by default, so a call site that sent anything but the row's own pin
#: (a constant, the diagnostic target) is refused by the stand-in M9s below.
AGENT_PIN = TriggerTarget(kind="agent", id="agt_" + "7" * 32, version=3)


def repin(su: psycopg.Connection, trigger: uuid.UUID, target: TriggerTarget = AGENT_PIN) -> None:
    """The trigger now pins ``target`` (the superuser plants it, as an update would)."""
    su.execute(
        "UPDATE m11_triggers.triggers SET target_kind = %s, target_id = %s, target_version = %s "
        "WHERE id = %s",
        (target.kind, target.id, target.version, trigger),
    )


class Orchestrator:
    """``start_triggered_run``, checking the credential the way M9's commit does."""

    def __init__(self, su: psycopg.Connection) -> None:
        self.su = su
        self.starts: list[Start] = []
        self.refuse_with: str | None = None
        self.lose_answer = False
        self.commit_then_lose = False
        self.response: TriggerResponse | None = None
        self.waits: list[tuple[str, str, float, bool]] = []

    def _live(self, ctx: TenantContext, trigger_id: str, run_id: str) -> bool:
        found = self.su.execute(
            "SELECT c.kind, c.tenant_id, f.trigger_id, f.run_id "
            "FROM oaf.credentials c JOIN m11_triggers.trigger_firings f "
            "ON f.id = c.bound_source_id "
            "WHERE c.hash = %s AND NOT c.revoked AND c.expires_at > now() "
            "AND c.bound_source_kind = 'webhook_firing'",
            (ctx.credential_hash.get_secret_value(),),
        ).fetchone()
        return (
            found is not None
            and found[0] == "job"
            and from_uuid(found[1], "ten") == ctx.tenant_id
            and from_uuid(found[2], "trg") == trigger_id
            and from_uuid(found[3], "run") == run_id
        )

    async def await_trigger_response(
        self, ctx: TenantContext, trigger_id: str, run_id: str, timeout_s: float
    ) -> TriggerResponse | None:
        live = self._live(ctx, trigger_id, run_id)
        self.waits.append((trigger_id, run_id, timeout_s, live))
        if not live:
            raise ApiError("auth.unauthenticated", status=401)
        return self.response

    async def start_triggered_run(
        self,
        ctx: TenantContext,
        trigger_id: str,
        firing_key: str,
        input: dict[str, Any],
        limits: TriggerLimits,
        run_id: str,
        target: TriggerTarget,
        source_node_id: str | None,
    ) -> TriggeredRunRef:
        found = self.su.execute(
            "SELECT c.kind, c.tenant_id, f.trigger_id, f.run_id "
            "FROM oaf.credentials c JOIN m11_triggers.trigger_firings f "
            "ON f.id = c.bound_source_id "
            "WHERE c.hash = %s AND NOT c.revoked AND c.expires_at > now() "
            "AND c.bound_source_kind = 'webhook_firing'",
            (ctx.credential_hash.get_secret_value(),),
        ).fetchone()
        live = (
            found is not None
            and found[0] == "job"
            and from_uuid(found[1], "ten") == ctx.tenant_id
            and from_uuid(found[2], "trg") == trigger_id
            and from_uuid(found[3], "run") == run_id
        )
        self.starts.append(
            Start(ctx, trigger_id, firing_key, input, limits, run_id, live, target, source_node_id)
        )
        if not live:
            raise ApiError("auth.unauthenticated", status=401)
        if target != pinned_target(self.su, trigger_id) or source_node_id != pinned_node(
            self.su, trigger_id
        ):
            # M9 starts only what the bound trigger's row pins (oaf-kernel#216), at the row's
            # node (oaf-orchestrator#104).
            raise ApiError("auth.forbidden", status=403)
        if self.refuse_with is not None:
            raise ApiError(self.refuse_with, status=429)
        if self.lose_answer:
            if self.commit_then_lose:
                # The run committed at M9, and the answer was lost on the way back.
                self.su.execute(
                    "INSERT INTO m09_orchestrator.standin_committed (run_id) VALUES (%s)",
                    (to_uuid(run_id, "run"),),
                )
            raise TimeoutError("no answer")
        return TriggeredRunRef(run_id=run_id, created=True)


class Audit:
    def __init__(self) -> None:
        self.entries: list[tuple[AuditEntry, str]] = []
        self.attempts: list[str] = []
        self.fail_times = 0

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry, key: str) -> None:
        self.attempts.append(key)
        if self.fail_times > 0:
            self.fail_times -= 1
            raise ConnectionError("audit down")
        self.entries.append((entry, key))


#: The agent lifecycle lock's key as oaf-api's M06 takes it, written out here rather than imported
#: from the code under test, so a key that drifts from it fails the probe below.
SHARED_AGENT_LOCK = "hashtextextended('oaf.agent_lifecycle:' || %s || ':' || %s, 0)"


class Agents:
    """M06's ``current_published``, keyed by (tenant, agent): the tenant is the caller's.

    With ``probe`` set (a superuser connection in autocommit), each ask also records whether some
    other session holds the agent's lifecycle lock under the shared key at that moment, in
    ``locked``: a transaction-scoped try-lock that, when it succeeds, is released at once.
    """

    def __init__(self) -> None:
        self.live: dict[tuple[str, str], int] = {}
        self.asked: list[str] = []
        self.probe: psycopg.Connection | None = None
        self.locked: list[bool] = []

    def stop(self, tenant_id: str, agent_id: str) -> None:
        self.live.pop((tenant_id, agent_id), None)

    def _held_elsewhere(self, ctx: TenantContext, agent_id: str) -> bool:
        assert self.probe is not None
        tenant = str(to_uuid(ctx.tenant_id, "ten"))
        found = self.probe.execute(
            f"SELECT pg_try_advisory_xact_lock({SHARED_AGENT_LOCK})", (tenant, agent_id)
        ).fetchone()
        assert found is not None
        return not found[0]

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef:
        self.asked.append(ctx.credential_hash.get_secret_value())
        if self.probe is not None:
            self.locked.append(self._held_elsewhere(ctx, agent_id))
        version = self.live.get((ctx.tenant_id, agent_id))
        if version is None:
            raise ApiError("agent.not_published", status=409)
        return AgentVersionRef(agent_id=agent_id, version=version)


#: The workflow lifecycle lock's key as oaf-api's M08 must take it, written out for the same reason.
SHARED_WORKFLOW_LOCK = "hashtextextended('oaf.workflow_lifecycle:' || %s || ':' || %s, 0)"


class Workflows:
    """M08's two reads, keyed by (tenant, workflow): the tenant is always the caller's.

    ``publish`` freezes a new version with its trigger nodes and makes it live; ``stop`` leaves
    no live version. ``probe`` and ``locked`` work as ``Agents``' do, on the workflow's key.
    """

    def __init__(self) -> None:
        self.live: dict[tuple[str, str], int] = {}
        self.versions: dict[tuple[str, str], dict[int, list[TriggerNodeSpec]]] = {}
        self.asked: list[tuple[str, str]] = []  # (operation, credential hash)
        # (read, the operation_id it was sent with), in the order of ``asked``.
        self.operations: list[tuple[str, str | None]] = []
        self.probe: psycopg.Connection | None = None
        self.locked: list[bool] = []

    def publish(self, tenant_id: str, workflow_id: str, nodes: list[TriggerNodeSpec]) -> int:
        versions = self.versions.setdefault((tenant_id, workflow_id), {})
        version = max(versions, default=0) + 1
        versions[version] = list(nodes)
        self.live[(tenant_id, workflow_id)] = version
        return version

    def stop(self, tenant_id: str, workflow_id: str) -> None:
        self.live.pop((tenant_id, workflow_id), None)

    def _held_elsewhere(self, ctx: TenantContext, workflow_id: str) -> bool:
        assert self.probe is not None
        tenant = str(to_uuid(ctx.tenant_id, "ten"))
        found = self.probe.execute(
            f"SELECT pg_try_advisory_xact_lock({SHARED_WORKFLOW_LOCK})", (tenant, workflow_id)
        ).fetchone()
        assert found is not None
        return not found[0]

    async def current_published(
        self, ctx: TenantContext, workflow_id: str, *, operation_id: str | None = None
    ) -> WorkflowVersionRef:
        self.asked.append(("current_published", ctx.credential_hash.get_secret_value()))
        self.operations.append(("current_published", operation_id))
        if self.probe is not None:
            self.locked.append(self._held_elsewhere(ctx, workflow_id))
        if (ctx.tenant_id, workflow_id) not in self.versions:
            raise ApiError("workflow.not_found", status=404)
        version = self.live.get((ctx.tenant_id, workflow_id))
        if version is None:
            raise ApiError("workflow.not_published", status=409)
        return WorkflowVersionRef(workflow_id=workflow_id, version=version)

    async def trigger_nodes(
        self, ctx: TenantContext, ref: WorkflowVersionRef, *, operation_id: str | None = None
    ) -> list[TriggerNodeSpec]:
        self.asked.append(("trigger_nodes", ctx.credential_hash.get_secret_value()))
        self.operations.append(("trigger_nodes", operation_id))
        nodes = self.versions.get((ctx.tenant_id, ref.workflow_id), {}).get(ref.version)
        if nodes is None:
            raise ApiError("workflow.version_not_found", status=404)
        return list(nodes)


def login_url(login: str) -> str:
    url, secrets_dir = require_database()
    password = (secrets_dir / f"{login}.password").read_text().strip()
    return (
        make_url(url)
        .set(drivername="postgresql+psycopg", username=login, password=password)
        .render_as_string(hide_password=False)
    )


def context(credential: Credential, subject: uuid.UUID | None = None) -> TenantContext:
    """The context ``gateway_context`` would resolve for a planted credential."""
    kind: CredentialKind = credential.kind  # type: ignore[assignment]
    actor = Actor(kind="user", id=from_uuid(subject or uuid.uuid4(), "usr"))
    if kind == "api_key":
        actor = Actor(kind="api_key", id=new_id("key"))
    return TenantContext(
        tenant_id=from_uuid(credential.tenant, "ten"),
        actor=actor,
        credential=kind,
        credential_hash=SecretStr(credential.hash),
        source="ui",
        request_id=new_id("req"),
    )


@dataclass
class Wiring:
    service: TriggerService
    identity: Identity
    vault: Vault
    orchestrator: Orchestrator
    audit: Audit
    engine: AsyncEngine
    worker: AsyncEngine
    rows: Rows
    su: psycopg.Connection
    # The trigger service's firing login (oaf-triggers#24): the schedule and watcher loops'.
    firing: AsyncEngine
    agents: Agents
    workflows: Workflows = field(default_factory=Workflows)
    extra: dict[str, Any] = field(default_factory=dict)

    def tenant_ctx(self, kind: str = "session") -> tuple[uuid.UUID, TenantContext]:
        tenant = self.rows.tenant()
        return tenant, context(self.rows.credential(kind, tenant=tenant))


@pytest.fixture
async def wiring(rows: Rows, su: psycopg.Connection) -> AsyncIterator[Wiring]:
    engine = create_engine(login_url("oaf_app"))
    worker = create_engine(login_url("oaf_worker"))
    firing = create_engine(login_url("oaf_triggers_worker"))
    identity, vault, orchestrator, audit = Identity(), Vault(), Orchestrator(su), Audit()
    agents = Agents()
    workflows = Workflows()
    service = TriggerService(
        engine=engine,
        worker_engine=worker,
        identity=identity,
        vault=vault,
        orchestrator=orchestrator,
        audit=audit,
        agents=agents,
        workflows=workflows,
        public_url=PUBLIC_URL,
    )
    try:
        yield Wiring(
            service,
            identity,
            vault,
            orchestrator,
            audit,
            engine,
            worker,
            rows,
            su,
            firing,
            agents,
            workflows,
        )
    finally:
        await engine.dispose()
        await worker.dispose()
        await firing.dispose()


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def trigger_uuid(trigger_id: str) -> uuid.UUID:
    return to_uuid(trigger_id, "trg")
