# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The other modules the administration service calls, each narrowed to what it uses.

Production implementations are in ``oaf_triggers.clients`` (ADR 0020 internal calls); tests pass
the kernel's fakes or their own stand-ins. Every method takes the caller's ``TenantContext``: the
callee derives the tenant from that credential and never from an argument.

* ``Identity`` -- M01's ``authorize``, the one permission check.
* ``Vault`` -- M03's ``create_webhook_secret``, ``replace_webhook_secret`` and
  ``delete_webhook_secret`` (the kernel's ``WebhookSecrets``, oaf-api#429), which is how a webhook
  signing secret is kept: M3 stores it encrypted with ``purpose="webhook_signing"`` bound to the
  endpoint id, and this module keeps only its ``sec_…`` handle (contract M11 *Depends on*, ruling
  R24). Replace and delete name the endpoint too: M3 refuses a handle bound to another one.
* ``Orchestrator`` -- M09's ``start_triggered_run``, under a firing's bound ``job`` credential, and
  ``await_trigger_response``, which a with-result webhook waits on under the same credential.
* ``WebhookSigning`` -- M03's ``verify_webhook_signature``: no credential, the signing secret named
  by its handle and the endpoint it is bound to; M3 answers only yes or no (ruling R24).
* ``Audit`` -- M13's ``record_audit``, written after the change commits (P2-G10).
* ``EgressFetch`` -- M10's ``proxy_fetch``, the **only** way a watcher reaches its source (R8,
  R18): under the poll job's bound credential, route kind ``watcher``. M10 resolves the host once,
  checks and connects to that one address, re-checks every redirect hop the same way and applies
  the operator's egress allowlist by tenant and route kind; every refusal is one
  ``egress.unreachable``.
* ``SecretUse`` -- M3's ``use_secret``, by handle, for a watcher whose poll job names a secret
  (the binding's ``secret_id``, oaf-api#421). The plaintext lives for the one fetch.
* ``IntakeFiles`` -- M18's intake ``store_file`` (oaf-kernel#213), under an email-intake job's
  bound credential: one attachment, stored as a file of that firing's own trigger.
* ``InstallationAudit`` -- M13's ``record_installation_audit``, for the operator's mail domain
  (ruling R5): installation scope, no credential forwarded.
"""

from typing import Any, Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import Target
from oaf_kernel.contracts.m03_vault import SecretMeta, SecretValue
from oaf_kernel.contracts.m05_tools import ConnectionInfo
from oaf_kernel.contracts.m09_orchestrator import (
    TriggeredRunRef,
    TriggerLimits,
    TriggerResponse,
)
from oaf_kernel.contracts.m10_runner import OutboundRequest, OutboundResponse
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.contracts.m18_files import FileMeta

__all__ = [
    "Audit",
    "EgressFetch",
    "Identity",
    "InstallationAudit",
    "IntakeFiles",
    "Orchestrator",
    "SecretUse",
    "Vault",
    "WebhookSigning",
]


class Identity(Protocol):
    async def authorize(
        self,
        ctx: TenantContext,
        action: str,
        target: Target | None = None,
        *,
        operation_id: str | None = None,
    ) -> None:
        """M01's ``authorize``. ``operation_id`` is the public operation the caller is serving
        (``AuthorizeRequest.operation_id``, oaf-kernel#212); ``None`` sends none."""
        ...


class Vault(Protocol):
    async def create_webhook_secret(
        self,
        ctx: TenantContext,
        endpoint_id: str,
        name: str,
        value: SecretValue,
        description: str | None = None,
    ) -> SecretMeta: ...

    async def replace_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str, value: SecretValue
    ) -> SecretMeta: ...

    async def delete_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str
    ) -> None: ...


class Orchestrator(Protocol):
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
        """Start the firing's run of ``target``, the frozen version the trigger row pins
        (oaf-kernel#216), at ``source_node_id``, the row's workflow trigger node or ``None``
        (oaf-orchestrator#104). M9 refuses ``auth.forbidden`` unless both are exactly what
        ``oaf.bound_trigger_target()`` answers for the firing's credential."""
        ...

    async def await_trigger_response(
        self, ctx: TenantContext, trigger_id: str, run_id: str, timeout_s: float
    ) -> TriggerResponse | None:
        """The run's webhook response, or ``None`` when the wait ends first (the run carries on)."""
        ...


class WebhookSigning(Protocol):
    async def verify_webhook_signature(
        self,
        secret_id: str,
        endpoint_id: str,
        algorithm: Literal["hmac-sha256"],
        message: bytes,
        signature: bytes,
    ) -> bool: ...


class Audit(Protocol):
    async def record_audit(self, ctx: TenantContext, entry: AuditEntry, key: str) -> None:
        """Store one entry; ``key`` is the idempotency key the retry sends unchanged."""
        ...


class EgressFetch(Protocol):
    async def proxy_fetch(self, ctx: TenantContext, request: OutboundRequest) -> OutboundResponse:
        """One request through M10's egress proxy under ``ctx``; ``egress.unreachable`` (502, no
        details) for every refusal and every unreachable target."""
        ...


class SecretUse(Protocol):
    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue:
        """The plaintext of one secret, by handle, for one operation (M3 ``SecretUse``)."""
        ...


class WatcherConnections(Protocol):
    async def get_watcher_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> ConnectionInfo:
        """The connection **this poll's own binding names** (M05, P4S-30): its kind, its
        ``secret_hosts`` and the ``sec_…`` handle, never a secret value. Any other connection is
        ``auth.forbidden`` before the row is read, so a poll learns nothing about what it may not
        have (oaf-api#566)."""
        ...


class IntakeFiles(Protocol):
    async def store_intake_file(
        self,
        ctx: TenantContext,
        trigger_id: str,
        name: str,
        content_type: str,
        data: bytes,
        key: str,
    ) -> FileMeta:
        """Store one attachment as a file of ``trigger_id`` under the intake job's credential;
        ``key`` is the idempotency key a retry sends unchanged, so a retried job stores nothing
        twice."""
        ...


class InstallationAudit(Protocol):
    async def record_installation_audit(self, entry: AuditEntry, key: str) -> None:
        """Store one installation-scope entry (no credential); ``key`` as ``Audit``'s."""
        ...
