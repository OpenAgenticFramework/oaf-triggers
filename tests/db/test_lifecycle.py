# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The tenancy lifecycle consumer and A89 against the migrated database (oaf-triggers#2).

M2's outbox rows are planted as M2's definers write them (the event row, and the lifecycle state it
leaves in ``oaf.tenant_links``), then read through M2's own reader as the worker login and applied
through A89 as the maintenance login, as ``TenancyLifecycleConsumer`` does in production. That
login is the trigger service's own, ``oaf_triggers_maintenance`` (oaf-triggers#24): the consumer
here is built by ``build_consumer`` from the service's settings, pointed at the password files
bootstrap wrote, with **no** ``oaf_maint`` password anywhere it can read.
"""

import shutil
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import psycopg
import pytest
from oaf_kernel.db import create_engine
from sqlalchemy.engine import make_url

from oaf_triggers.consumers import TenancyLifecycleConsumer, build_consumer
from oaf_triggers.settings import SettingError, Settings
from tests.db.test_schedules import plant_schedule
from tests.dbfixtures import SCHEMA, Rows, connect, require_database

STATE_AFTER = {
    "tenancy.tenant.suspended": "suspended",
    "tenancy.tenant.reactivated": "active",
    "tenancy.tenant.deleted": "deleted",
    "tenancy.tenant.restored": "active",
}


class Outbox:
    def __init__(self, su: psycopg.Connection) -> None:
        self.su = su
        self.events: list[uuid.UUID] = []

    def emit(self, tenant: uuid.UUID, event_type: str, *, move_state: bool = True) -> uuid.UUID:
        event = uuid.uuid4()
        with self.su.transaction():
            self.su.execute(
                "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, "
                "payload) VALUES (%s, %s, %s, 'system', 'planted', '{}'::jsonb)",
                (event, tenant, event_type),
            )
            if move_state:
                self.su.execute(
                    "UPDATE oaf.tenant_links SET state = %s WHERE tenant_id = %s",
                    (STATE_AFTER[event_type], tenant),
                )
        self.events.append(event)
        return event

    def start_at_the_head(self) -> None:
        self.su.execute(
            f"UPDATE {SCHEMA}.lifecycle_cursor SET xact = (SELECT COALESCE(max(xact::text::bigint),"
            " 0) FROM m02_tenancy.outbox)"
        )

    def cleanup(self) -> None:
        if self.events:
            self.su.execute("DELETE FROM m02_tenancy.outbox WHERE id = ANY(%s)", (self.events,))


@pytest.fixture
def outbox(su: psycopg.Connection) -> Iterator[Outbox]:
    found = Outbox(su)
    found.start_at_the_head()
    try:
        yield found
    finally:
        found.cleanup()


def service_settings(secrets: Path) -> Settings:
    """The trigger service's settings as the install wires them (glue compose): the database from
    the test cluster, each login's password file from ``secrets``, nothing else."""
    url, _ = require_database()
    db = make_url(url)
    return Settings(
        database_host=db.host or "localhost",
        database_port=db.port or 5432,
        database_name=db.database or "oaf",
        database_password_file=secrets / "oaf_app.password",
        worker_database_password_file=secrets / "oaf_worker.password",
        triggers_worker_database_password_file=secrets / "oaf_triggers_worker.password",
        maint_database_password_file=secrets / "oaf_triggers_maintenance.password",
    )


@pytest.fixture
def secrets_without_oaf_maint(tmp_path: Path) -> Path:
    """The service logins' password files bootstrap wrote, copied without ``oaf_maint``'s: a real
    install stores that password nowhere (ADR 0010 point 7a), so nothing the service runs may need
    it."""
    _, secrets_dir = require_database()
    held = tmp_path / "secrets"
    held.mkdir()
    for name in ("oaf_app", "oaf_worker", "oaf_triggers_worker", "oaf_triggers_maintenance"):
        shutil.copy(secrets_dir / f"{name}.password", held / f"{name}.password")
    assert not (held / "oaf_maint.password").exists()
    return held


@pytest.fixture
async def consumer(secrets_without_oaf_maint: Path) -> AsyncIterator[TenancyLifecycleConsumer]:
    settings = service_settings(secrets_without_oaf_maint)
    reader = create_engine(settings.worker_conninfo_url())
    built, maint = build_consumer(settings, reader)
    try:
        yield built
    finally:
        await reader.dispose()
        await maint.dispose()


def plant_trigger(rows: Rows, tenant: uuid.UUID, *, enabled: bool = True) -> uuid.UUID:
    return plant_schedule(rows, tenant, next_fire_at="now() + interval '1 hour'", enabled=enabled)


def states(su: psycopg.Connection, tenant: uuid.UUID) -> dict[uuid.UUID, tuple[bool, bool]]:
    return {
        r[0]: (r[1], r[2])
        for r in su.execute(
            f"SELECT id, enabled, disabled_by_suspension FROM {SCHEMA}.triggers "
            "WHERE tenant_id = %s",
            (tenant,),
        ).fetchall()
    }


def changes(su: psycopg.Connection, trigger: uuid.UUID) -> list[tuple[str, Any]]:
    return [
        (r[0], r[1]["by"])
        for r in su.execute(
            f"SELECT type, payload FROM {SCHEMA}.outbox WHERE trigger_id = %s AND type IN "
            "('trigger.trigger.enabled', 'trigger.trigger.disabled') ORDER BY seq",
            (trigger,),
        ).fetchall()
    ]


async def test_lifecycle_event_consumer_turns_triggers_off_and_back_exactly(
    su: psycopg.Connection, rows: Rows, outbox: Outbox, consumer: TenancyLifecycleConsumer
) -> None:
    """Suspension turns off every enabled trigger and marks it; reactivation turns on exactly
    those. A trigger a person had turned off stays off. Another tenant is untouched."""
    tenant, bystander = rows.tenant(), rows.tenant()
    on, off = plant_trigger(rows, tenant), plant_trigger(rows, tenant, enabled=False)
    theirs = plant_trigger(rows, bystander)

    outbox.emit(tenant, "tenancy.tenant.suspended")
    assert await consumer.poll_once() == 1
    assert states(su, tenant) == {on: (False, True), off: (False, False)}
    assert changes(su, on) == [("trigger.trigger.disabled", "tenant_suspended")]

    outbox.emit(tenant, "tenancy.tenant.reactivated")
    assert await consumer.poll_once() == 1
    assert states(su, tenant) == {on: (True, False), off: (False, False)}
    assert changes(su, on)[-1] == ("trigger.trigger.enabled", "tenant_reactivated")
    assert changes(su, off) == []
    assert states(su, bystander) == {theirs: (True, False)}
    # Applied once: a second poll finds nothing new.
    assert await consumer.poll_once() == 0


async def test_restore_reenables_no_triggers_or_deliveries(
    su: psycopg.Connection, rows: Rows, outbox: Outbox, consumer: TenancyLifecycleConsumer
) -> None:
    """Deletion turns every enabled trigger off; a restore clears the mark and turns none back
    on (deletion destroyed the secrets they use), so a later reactivation has nothing to turn on:
    every trigger enabled before stays off until a person turns it on."""
    tenant = rows.tenant()
    first, second = plant_trigger(rows, tenant), plant_trigger(rows, tenant)
    # Both committed before the consumer ran: it applies them in order, as late as they are.
    outbox.emit(tenant, "tenancy.tenant.deleted")
    outbox.emit(tenant, "tenancy.tenant.restored")
    assert await consumer.poll_once() == 2
    assert states(su, tenant) == {first: (False, False), second: (False, False)}
    # Nothing marked, so a later suspension and reactivation turn nothing on either.
    outbox.emit(tenant, "tenancy.tenant.suspended")
    outbox.emit(tenant, "tenancy.tenant.reactivated")
    await consumer.poll_once()
    assert states(su, tenant) == {first: (False, False), second: (False, False)}
    assert all(e[0] == "trigger.trigger.disabled" for e in changes(su, first))


async def test_a_late_event_does_not_undo_a_later_one(
    su: psycopg.Connection, rows: Rows, outbox: Outbox, consumer: TenancyLifecycleConsumer
) -> None:
    """A suspension applied after the tenant was reactivated (M2 committed both, the consumer
    reads them late) turns nothing off: A89 acts only while the tenant is in the state named."""
    tenant = rows.tenant()
    trigger = plant_trigger(rows, tenant)
    outbox.emit(tenant, "tenancy.tenant.suspended", move_state=False)  # state already moved on
    assert await consumer.poll_once() == 1  # applied, and changed nothing
    assert states(su, tenant) == {trigger: (True, False)}
    assert changes(su, trigger) == []


def test_lifecycle_definer_takes_tenant_from_event_row(
    su: psycopg.Connection, rows: Rows, outbox: Outbox
) -> None:
    """A89 is the maintenance login's alone, takes nothing but an event id, and an id that names
    no lifecycle row is refused, never read as a tenant."""
    tenant = rows.tenant()
    trigger = plant_trigger(rows, tenant)
    event = outbox.emit(tenant, "tenancy.tenant.suspended")
    for login in ("oaf_app", "oaf_worker", "oaf_triggers_worker"):
        with connect(login) as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(f"SELECT {SCHEMA}.on_tenant_lifecycle(%s)", (event,))
    # The operator's login keeps 0005's grant and is refused by the body (oaf-triggers#24).
    with connect("oaf_maint") as conn, pytest.raises(psycopg.errors.InsufficientPrivilege) as no:
        conn.execute(f"SELECT {SCHEMA}.on_tenant_lifecycle(%s)", (event,))
    assert "only installation maintenance" in str(no.value)
    with connect("oaf_triggers_maintenance") as conn:
        with pytest.raises(psycopg.Error):
            conn.execute(f"SELECT {SCHEMA}.on_tenant_lifecycle(%s)", (tenant,))  # not an event
        conn.rollback()
        [(changed,)] = conn.execute(f"SELECT {SCHEMA}.on_tenant_lifecycle(%s)", (event,)).fetchall()
        conn.commit()
    assert changed == 1
    assert states(su, tenant) == {trigger: (False, True)}


async def test_the_consumer_stops_a_suspended_tenants_triggers_and_a_deleted_ones_with_no_oaf_maint(
    su: psycopg.Connection,
    rows: Rows,
    outbox: Outbox,
    consumer: TenancyLifecycleConsumer,
    secrets_without_oaf_maint: Path,
) -> None:
    """oaf-triggers#24, the done-when: built from the service's own settings and the password files
    bootstrap writes, with no ``oaf_maint`` password present, the consumer applies as
    ``oaf_triggers_maintenance``. A suspended tenant's enabled triggers are turned off and marked;
    a deleted one's are turned off for good (the grace-end purge then removes the rows,
    ``m11_triggers.purge_tenant_rows``). Another tenant's are untouched."""
    url = make_url(service_settings(secrets_without_oaf_maint).maint_conninfo_url())
    assert url.username == "oaf_triggers_maintenance"
    suspended, deleted, bystander = rows.tenant(), rows.tenant(), rows.tenant()
    s_on = plant_trigger(rows, suspended)
    d_on, d_off = plant_trigger(rows, deleted), plant_trigger(rows, deleted, enabled=False)
    theirs = plant_trigger(rows, bystander)

    outbox.emit(suspended, "tenancy.tenant.suspended")
    outbox.emit(deleted, "tenancy.tenant.deleted")
    assert await consumer.poll_once() == 2
    assert states(su, suspended) == {s_on: (False, True)}
    assert states(su, deleted) == {d_on: (False, True), d_off: (False, False)}
    assert changes(su, s_on) == [("trigger.trigger.disabled", "tenant_suspended")]
    assert changes(su, d_on) == [("trigger.trigger.disabled", "tenant_deleted")]
    assert states(su, bystander) == {theirs: (True, False)}
    [(cursor,)] = su.execute(f"SELECT xact FROM {SCHEMA}.lifecycle_cursor").fetchall()
    assert cursor > 0


def test_the_service_refuses_to_start_its_consumer_without_its_own_login(
    secrets_without_oaf_maint: Path,
) -> None:
    """No fallback: without the maintenance login's password file, or pointed at ``oaf_maint``,
    the consumer is not built (``__main__`` stops the start) rather than silently not running."""
    settings = service_settings(secrets_without_oaf_maint)
    with pytest.raises(SettingError, match="OAF_MAINT_DATABASE_PASSWORD_FILE"):
        settings.model_copy(update={"maint_database_password_file": None}).maint_conninfo_url()
    with pytest.raises(SettingError, match="may not be oaf_maint"):
        settings.model_copy(update={"maint_database_user": "oaf_maint"}).maint_conninfo_url()
    with pytest.raises(SettingError, match="may not be oaf_maint"):
        settings.model_copy(
            update={"triggers_worker_database_user": "oaf_maint"}
        ).triggers_worker_conninfo_url()
