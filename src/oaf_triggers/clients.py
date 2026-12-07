# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The production clients for M11's outward calls: ADR 0020 internal calls, built from settings.

Each class adapts one kernel internal-call client to the narrow protocol of ``oaf_triggers.ports``.
A port method takes the caller's ``TenantContext``; a wire operation takes one request model and
reads the credential from the call context, so every method binds ``ctx`` around its call
(``bind_credential``), which is what makes the kernel client forward that credential and no other.

**Idempotency keys are the caller's.** A mutating operation is sent only inside an
``idempotency_key(...)`` block, and the key comes from durable state: a firing's id for its start,
the audit entry's own key for its retries.

**M03's signing-secret operations** (oaf-kernel#161, oaf-api#429): ``VaultClient`` calls
``create_webhook_secret``, ``replace_webhook_secret`` and ``delete_webhook_secret`` on M3's
listener under the caller's own credential. Create and replace carry the value, so they are never
deduplicated by M3 (``returns_secret``); a retried create meets ``vault.secret_name_taken``.

**``SigningClient``** calls M3's ``verify_webhook_signature`` with no credential and **no
tenant**: A79 (``oaf.resolve_webhook_endpoint``) never answers one (pinned so by oaf-api's guard),
and the tenant is optional on the wire (oaf-kernel#162). The handle bound to the endpoint, both
unguessable, with the HMAC, is the check. ``UndeclaredSigning`` stays for a process built without
M3 (the app's default): it raises ``SigningUnavailable`` and the handler answers
``webhook.unavailable`` (503) without creating a firing, as it does when M3 answers
``vault.unavailable``.

**``EgressClient``** calls M10's ``proxy_fetch`` on the runner's internal listener under the
watcher poll job's bound credential, route kind ``watcher`` (``FETCH_ROUTE_OWNERS``: service
``triggers`` under ``job``). Neither the request nor the answer is logged here, and the kernel
adapter never logs either (``returns_secret``).

**``AgentsClient``** calls M06's ``current_published`` on ``oaf-api``'s internal listener under the
caller's credential (``AgentsInternalV1``, caller ``triggers``): the agent target check at create
and enable. A read, so it carries no idempotency key.

**``WorkflowsClient``** calls M08's ``current_published`` and ``trigger_nodes`` on ``oaf-api``'s
internal listener under the caller's credential (``WorkflowsInternalV1``, caller ``triggers``):
the workflow target check, and the version's trigger nodes read inside
``set_triggers_enabled_for``. Both are reads.

**``FilesClient``** calls M18's intake ``store_file`` on ``oaf-api``'s internal listener under an
email-intake job's bound credential (``FilesInternalV1``, caller ``triggers``, kind ``job``): one
attachment per call, as a file of that firing's own trigger. Keyed by the firing and the
attachment's position, so a retried job stores nothing twice.

**``InstallationAuditClient``** calls M13's ``record_installation_audit`` with no credential: the
operator's mail domain is installation scope (ruling R5).

**``SecretUseClient``** calls M3's ``use_secret`` (oaf-kernel#226, caller ``triggers``, kind
``job``): a connector watcher's poll asks for the value of the handle **its own connection** names,
for one fetch, and the value never leaves the caller's locals (rule 5). The sample watcher's poll
jobs name no secret and never call it.

**``WatcherConnectionsClient``** calls M5's ``get_watcher_connection`` (oaf-kernel#224,
oaf-api#566): the connection the poll's **binding** names -- its kind, its ``secret_hosts`` and the
``sec_…`` handle, never a value. Any other connection is refused before the row is read.
"""

import base64
import uuid
from dataclasses import dataclass
from typing import Any, Literal

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import AuthorizeRequest, IdentityInternalV1, Target
from oaf_kernel.contracts.m03_vault import (
    CreateWebhookSecret,
    DeleteWebhookSecret,
    ReplaceWebhookSecret,
    SecretMeta,
    SecretValue,
    UseSecret,
    VaultInternalV1,
    VerifyWebhookSignature,
)
from oaf_kernel.contracts.m05_tools import ConnectionInfo, GetConnection, ToolsInternalV1
from oaf_kernel.contracts.m06_agents import (
    AgentsInternalV1,
    AgentVersionRef,
    CurrentPublishedRequest,
)
from oaf_kernel.contracts.m08_workflows import (
    CurrentPublishedRequest as WorkflowCurrentPublishedRequest,
)
from oaf_kernel.contracts.m08_workflows import (
    TriggerNodeSpec,
    TriggerNodesRequest,
    WorkflowsInternalV1,
    WorkflowVersionRef,
)
from oaf_kernel.contracts.m09_orchestrator import (
    AwaitTriggerResponseRequest,
    OrchestratorInternalV1,
    StartTriggeredRunRequest,
    TriggeredRunRef,
    TriggerLimits,
    TriggerResponse,
)
from oaf_kernel.contracts.m10_runner import OutboundRequest, OutboundResponse, RunnerInternalV1
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.contracts.m13_observability import (
    ObservabilityInternalV1,
    RecordAudit,
    RecordInstallationAudit,
)
from oaf_kernel.contracts.m18_files import FileMeta, FilesInternalV1, StoreIntakeFile
from oaf_kernel.db import bind_credential
from oaf_kernel.internal import idempotency_key, internal_client

from oaf_triggers.settings import Settings

__all__ = [
    "AgentsClient",
    "AuditClient",
    "Clients",
    "EgressClient",
    "FilesClient",
    "IdentityClient",
    "InstallationAuditClient",
    "OrchestratorClient",
    "SecretUseUnavailable",
    "SigningClient",
    "SigningUnavailable",
    "SecretUseClient",
    "WatcherConnectionsClient",
    "UndeclaredSigning",
    "VaultClient",
    "WorkflowsClient",
    "build_clients",
]


class IdentityClient:
    """``ports.Identity`` over M01's internal listener."""

    def __init__(self, client: IdentityInternalV1) -> None:
        self._client = client

    async def authorize(
        self,
        ctx: TenantContext,
        action: str,
        target: Target | None = None,
        *,
        operation_id: str | None = None,
    ) -> None:
        with bind_credential(ctx):
            await self._client.authorize(
                AuthorizeRequest(action=action, target=target, operation_id=operation_id)
            )


class OrchestratorClient:
    """``ports.Orchestrator`` over M09's internal listener; the key is the firing's."""

    def __init__(self, client: OrchestratorInternalV1) -> None:
        self._client = client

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
        # ``target`` is what the trigger row pins (oaf-kernel#216) and ``source_node_id`` the
        # row's trigger node (oaf-orchestrator#104); M9 checks both against the firing
        # credential's bound trigger and starts exactly that version, at that node.
        request = StartTriggeredRunRequest(
            trigger_id=trigger_id,
            firing_key=firing_key,
            input=input,
            limits=limits,
            run_id=run_id,
            target=target,
            source_node_id=source_node_id,
        )
        # The pre-allocated run id names this firing's one start, so a retry of a lost answer
        # sends the same key.
        with bind_credential(ctx), idempotency_key(f"m11.start.{run_id}"):
            answer = await self._client.start_triggered_run(request)
        return TriggeredRunRef(run_id=answer.run_id, created=answer.created)

    async def await_trigger_response(
        self, ctx: TenantContext, trigger_id: str, run_id: str, timeout_s: float
    ) -> TriggerResponse | None:
        request = AwaitTriggerResponseRequest(
            trigger_id=trigger_id, run_id=run_id, timeout_s=timeout_s
        )
        with bind_credential(ctx):
            answer = await self._client.await_trigger_response(request)
        return answer.response


class AgentsClient:
    """``agent_targets.Agents`` over M06's internal listener, under the caller's credential."""

    def __init__(self, client: AgentsInternalV1) -> None:
        self._client = client

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef:
        with bind_credential(ctx):
            answer = await self._client.current_published(
                CurrentPublishedRequest(agent_id=agent_id)
            )
        return answer.ref


class WorkflowsClient:
    """``workflows.Workflows`` over M08's internal listener, under the caller's credential."""

    def __init__(self, client: WorkflowsInternalV1) -> None:
        self._client = client

    async def current_published(
        self, ctx: TenantContext, workflow_id: str, *, operation_id: str | None = None
    ) -> WorkflowVersionRef:
        with bind_credential(ctx):
            answer = await self._client.current_published(
                WorkflowCurrentPublishedRequest(workflow_id=workflow_id, operation_id=operation_id)
            )
        return answer.ref

    async def trigger_nodes(
        self, ctx: TenantContext, ref: WorkflowVersionRef, *, operation_id: str | None = None
    ) -> list[TriggerNodeSpec]:
        with bind_credential(ctx):
            answer = await self._client.trigger_nodes(
                TriggerNodesRequest(ref=ref, operation_id=operation_id)
            )
        return list(answer.nodes)


class AuditClient:
    """``ports.Audit`` over M13's internal listener."""

    def __init__(self, client: ObservabilityInternalV1) -> None:
        self._client = client

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry, key: str) -> None:
        with bind_credential(ctx), idempotency_key(key):
            await self._client.record_audit(RecordAudit(entry=entry))


class InstallationAuditClient:
    """``ports.InstallationAudit`` over M13's internal listener, with no credential."""

    def __init__(self, client: ObservabilityInternalV1) -> None:
        self._client = client

    async def record_installation_audit(self, entry: AuditEntry, key: str) -> None:
        with idempotency_key(key):
            await self._client.record_installation_audit(RecordInstallationAudit(entry=entry))


class FilesClient:
    """``ports.IntakeFiles`` over M18's internal listener, under the intake job's credential."""

    def __init__(self, client: FilesInternalV1) -> None:
        self._client = client

    async def store_intake_file(
        self,
        ctx: TenantContext,
        trigger_id: str,
        name: str,
        content_type: str,
        data: bytes,
        key: str,
    ) -> FileMeta:
        # ``Base64Bytes`` decodes what it is given, so the raw bytes go in encoded (oaf-kernel#63).
        request = StoreIntakeFile(
            trigger_id=trigger_id,
            name=name,
            content_type=content_type,
            data=base64.b64encode(data),
        )
        with bind_credential(ctx), idempotency_key(key):
            return await self._client.store_file(request)


class VaultClient:
    """``ports.Vault`` over M3's internal listener (oaf-api#429): the caller's credential is
    forwarded, so M3 stores and finds the secret in that tenant only."""

    def __init__(self, client: VaultInternalV1) -> None:
        self._client = client

    async def create_webhook_secret(
        self,
        ctx: TenantContext,
        endpoint_id: str,
        name: str,
        value: SecretValue,
        description: str | None = None,
    ) -> SecretMeta:
        request = CreateWebhookSecret(
            endpoint_id=endpoint_id, name=name, value=value, description=description
        )
        # The name is unique per tenant, so it names this one create.
        with bind_credential(ctx), idempotency_key(f"m11.secret.create.{name}"):
            return await self._client.create_webhook_secret(request)

    async def replace_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        request = ReplaceWebhookSecret(endpoint_id=endpoint_id, secret_id=secret_id, value=value)
        with bind_credential(ctx), idempotency_key(f"m11.secret.replace.{uuid.uuid4().hex}"):
            return await self._client.replace_webhook_secret(request)

    async def delete_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str
    ) -> None:
        request = DeleteWebhookSecret(endpoint_id=endpoint_id, secret_id=secret_id)
        # A handle is deleted once; a retry of a lost answer gets the stored one.
        with bind_credential(ctx), idempotency_key(f"m11.secret.delete.{secret_id}"):
            await self._client.delete_webhook_secret(request)


class SigningClient:
    """``ports.WebhookSigning`` over M3's internal listener: no credential, no tenant, a yes or
    no. Every non-match (unknown, deleted or other-endpoint handle, wrong signature) is ``False``;
    ``vault.unavailable`` is raised as M3's ``ApiError`` and the handler answers 503."""

    def __init__(self, client: VaultInternalV1) -> None:
        self._client = client

    async def verify_webhook_signature(
        self,
        secret_id: str,
        endpoint_id: str,
        algorithm: Literal["hmac-sha256"],
        message: bytes,
        signature: bytes,
    ) -> bool:
        # ``Base64Bytes`` decodes what it is given, so the raw bytes go in encoded (oaf-kernel#63).
        request = VerifyWebhookSignature(
            secret_id=secret_id,
            endpoint_id=endpoint_id,
            algorithm=algorithm,
            message=base64.b64encode(message),
            signature=base64.b64encode(signature),
        )
        return (await self._client.verify_webhook_signature(request)).valid


class EgressClient:
    """``ports.EgressFetch`` over M10's internal listener, under the caller's credential."""

    def __init__(self, client: RunnerInternalV1) -> None:
        self._client = client

    async def proxy_fetch(self, ctx: TenantContext, request: OutboundRequest) -> OutboundResponse:
        with bind_credential(ctx):
            return await self._client.proxy_fetch(request)


class SecretUseUnavailable(Exception):
    """M3's ``use_secret`` cannot be called from this process (module docstring)."""


class SecretUseClient:
    """``ports.SecretUse`` over M3's internal listener (oaf-kernel#226, declared for this service
    with ``kinds={"job"}``): the poll's own bound credential is forwarded, so M3 finds the secret
    in that tenant and refuses a handle the binding does not reach.

    The value lives for one fetch in the caller's locals and is never logged, stored or returned
    further (this repository's rule 5).
    """

    def __init__(self, client: VaultInternalV1) -> None:
        self._client = client

    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue:
        # Read-only and idempotent by nature: one handle, one reason, no key needed.
        with bind_credential(ctx):
            return await self._client.use_secret(UseSecret(secret_id=secret_id, reason=reason))


class WatcherConnectionsClient:
    """``ports.WatcherConnections`` over M5's internal listener (oaf-kernel#224, oaf-api#566): the
    connection this poll's binding names, with its handle and its ``secret_hosts``, never a
    value."""

    def __init__(self, client: ToolsInternalV1) -> None:
        self._client = client

    async def get_watcher_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> ConnectionInfo:
        with bind_credential(ctx):
            return await self._client.get_watcher_connection(
                GetConnection(connection_id=connection_id)
            )


class SigningUnavailable(Exception):
    """M3's ``verify_webhook_signature`` cannot be called from this process."""


class UndeclaredSigning:
    """``ports.WebhookSigning`` until the handler has the endpoint's tenant to send (module
    docstring)."""

    async def verify_webhook_signature(
        self,
        secret_id: str,
        endpoint_id: str,
        algorithm: Literal["hmac-sha256"],
        message: bytes,
        signature: bytes,
    ) -> bool:
        raise SigningUnavailable(
            "m03.verify_webhook_signature needs the endpoint's tenant, which A79 does not answer"
        )


@dataclass(frozen=True)
class Clients:
    """The clients one process uses, and the kernel clients under them to close."""

    identity: IdentityClient
    vault: VaultClient
    signing: SigningClient
    orchestrator: OrchestratorClient
    audit: AuditClient
    egress: EgressClient
    agents: AgentsClient
    workflows: WorkflowsClient
    files: FilesClient
    installation_audit: InstallationAuditClient
    #: A connector watcher's poll: the connection its binding names, and that connection's secret.
    watcher_connections: WatcherConnectionsClient
    secrets: SecretUseClient
    _closers: tuple[object, ...]

    async def aclose(self) -> None:
        for closer in self._closers:
            await closer.aclose()  # type: ignore[attr-defined]


def build_clients(settings: Settings) -> Clients:
    """The clients from settings: ``OAF_API_INTERNAL_URL``, ``OAF_ORCHESTRATOR_INTERNAL_URL``,
    ``OAF_RUNNER_INTERNAL_URL`` and this service's token (``OAF_SERVICE_TOKEN_FILE``);
    ``SettingError`` when the token is missing."""
    token = settings.required_service_token()
    api, orchestrator = settings.api_internal_url, settings.orchestrator_internal_url
    # ``internal_client`` takes the contract Protocol itself, which mypy reads as an abstract
    # class; the ignore keeps the client typed as that Protocol rather than as ``Any``.
    m01 = internal_client(IdentityInternalV1, api, token)  # type: ignore[type-abstract]
    m09 = internal_client(OrchestratorInternalV1, orchestrator, token)  # type: ignore[type-abstract]
    m13 = internal_client(ObservabilityInternalV1, api, token)  # type: ignore[type-abstract]
    m03 = internal_client(VaultInternalV1, api, token)  # type: ignore[type-abstract]
    runner = settings.runner_internal_url
    m10 = internal_client(RunnerInternalV1, runner, token)  # type: ignore[type-abstract]
    m06 = internal_client(AgentsInternalV1, api, token)  # type: ignore[type-abstract]
    m08 = internal_client(WorkflowsInternalV1, api, token)  # type: ignore[type-abstract]
    m18 = internal_client(FilesInternalV1, api, token)  # type: ignore[type-abstract]
    m05 = internal_client(ToolsInternalV1, api, token)  # type: ignore[type-abstract]
    return Clients(
        identity=IdentityClient(m01),
        vault=VaultClient(m03),
        signing=SigningClient(m03),
        orchestrator=OrchestratorClient(m09),
        audit=AuditClient(m13),
        egress=EgressClient(m10),
        agents=AgentsClient(m06),
        workflows=WorkflowsClient(m08),
        files=FilesClient(m18),
        installation_audit=InstallationAuditClient(m13),
        watcher_connections=WatcherConnectionsClient(m05),
        secrets=SecretUseClient(m03),
        _closers=(m01, m09, m13, m03, m10, m06, m08, m18, m05),
    )
