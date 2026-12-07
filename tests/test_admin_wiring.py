# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The administration slice's pieces that need no database: settings, production wiring, parsing."""

import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.exceptions import RequestValidationError
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m03_vault import SecretMeta, SecretValue
from oaf_kernel.contracts.m11_triggers import TriggerCreate, TriggerUpdate
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.internal.idempotency import bound_idempotency_key
from pydantic import SecretStr

from oaf_triggers.admin.routes import _parse
from oaf_triggers.app import create_app
from oaf_triggers.clients import VaultClient
from oaf_triggers.settings import SettingError, Settings

WEBHOOK = {
    "target": {"kind": "diagnostic", "id": "diagnostic", "version": 1},
    "webhook": {"auth_mode": "signature"},
}


def test_the_worker_login_needs_its_own_password_file(tmp_path: Path) -> None:
    app_password = tmp_path / "app"
    app_password.write_text("app-pass\n")
    settings = Settings(database_password_file=app_password)
    with pytest.raises(SettingError, match="OAF_WORKER_DATABASE_PASSWORD_FILE"):
        settings.worker_conninfo_url()
    worker_password = tmp_path / "worker"
    worker_password.write_text("worker-pass\n")
    settings = Settings(
        database_password_file=app_password, worker_database_password_file=worker_password
    )
    url = settings.worker_conninfo_url()
    assert "oaf_worker:worker-pass@postgres:5432/oaf" in url and "app-pass" not in url


def test_the_public_listener_refuses_to_start_without_a_service_token(tmp_path: Path) -> None:
    password = tmp_path / "pw"
    password.write_text("x")
    settings = Settings(database_password_file=password, worker_database_password_file=password)
    with pytest.raises(SettingError, match="OAF_SERVICE_TOKEN_FILE"):
        create_app(settings)


class _RecordingM3:
    """M3's listener client as ``VaultClient`` sees it: what it was sent, and under which key."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, object, str | None]] = []

    async def create_webhook_secret(self, request: object) -> SecretMeta:
        self.sent.append(("create", request, bound_idempotency_key()))
        return self._meta()

    @staticmethod
    def _meta() -> SecretMeta:
        return SecretMeta(
            id="sec_1",
            name="n",
            kind="api_key",
            description=None,
            created_by="usr_1",
            created_at=datetime.now(UTC),
            last_used_at=None,
            last_rotated_at=None,
        )

    async def replace_webhook_secret(self, request: object) -> SecretMeta:
        self.sent.append(("replace", request, bound_idempotency_key()))
        return self._meta()

    async def delete_webhook_secret(self, request: object) -> object:
        self.sent.append(("delete", request, bound_idempotency_key()))
        return None


async def test_the_vault_client_names_the_endpoint_on_every_secret_operation() -> None:
    """oaf-api#429: M3 refuses a replace or delete whose handle is bound to another endpoint, so
    the client must send the endpoint each time, and every mutating call carries a key."""
    m3 = _RecordingM3()
    vault = VaultClient(m3)  # type: ignore[arg-type]
    ctx = TenantContext(
        tenant_id=new_id("ten"),
        actor=Actor(kind="user", id=new_id("usr")),
        credential="session",
        credential_hash=SecretStr("0" * 64),
        source="ui",
        request_id=new_id("req"),
    )
    endpoint = str(uuid.uuid4())
    value = SecretValue(kind="api_key", fields={"api_key": SecretStr("whsec")})
    await vault.create_webhook_secret(ctx, endpoint, "webhook-signing-x", value)
    await vault.replace_webhook_secret(ctx, endpoint, "sec_1", value)
    await vault.delete_webhook_secret(ctx, endpoint, "sec_1")
    assert [op for op, _, _ in m3.sent] == ["create", "replace", "delete"]
    assert all(req.endpoint_id == endpoint for _, req, _ in m3.sent)
    assert all(key for _, _, key in m3.sent)


@pytest.mark.parametrize(
    "limits", [{"max_running": 0}, {"max_running": 1001}, {"max_starts_per_minute": 6001}]
)
def test_a_limit_out_of_range_is_its_own_error(limits: dict[str, int]) -> None:
    with pytest.raises(ApiError) as refused:
        _parse(TriggerCreate, {**WEBHOOK, **limits})
    assert (refused.value.code, refused.value.status) == ("trigger.limit_out_of_range", 400)
    with pytest.raises(ApiError):
        _parse(TriggerUpdate, limits)


def test_any_other_bad_body_is_a_validation_error() -> None:
    with pytest.raises(RequestValidationError):
        _parse(TriggerCreate, {"target": WEBHOOK["target"]})  # no spec at all
    assert _parse(TriggerCreate, WEBHOOK).kind == "webhook"
