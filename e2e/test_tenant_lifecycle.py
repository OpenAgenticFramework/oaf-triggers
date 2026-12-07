# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The tenancy lifecycle consumer stops a suspended or deleted workspace's triggers, end to end, on
a running stack with no ``oaf_maint`` password anywhere (oaf-triggers#24).

Not part of ``uv run pytest`` (``testpaths`` is ``tests``): it needs a whole stack up -- the glue
repository's compose, with this repository's image as ``triggers`` and an oaf-api image whose
bootstrap writes the trigger service's two password files -- and is run on purpose:

    OAF_E2E_COMPOSE_PROJECT=<project> uv run pytest e2e/test_tenant_lifecycle.py -q

It plants three workspaces with an enabled schedule trigger each through the stack's own database
container (the cluster administrator, the one identity a test may plant as), then writes what M2's
suspension and deletion write in their transaction: the outbox row and the workspace's state. Then
nothing but the stack acts: the triggers service's consumer reads M2's outbox as ``oaf_worker`` and
applies each event through A89 as ``oaf_triggers_maintenance``. The test passes only when the
suspended workspace's trigger is off and marked, the deleted one's is off and marked, the third is
untouched, and the triggers container holds no ``oaf_maint`` password file, and among its own
sessions (found by the container's addresses) the consumer's is ``oaf_triggers_maintenance`` and
none is ``oaf_maint``. Whatever it planted is removed afterwards, pass or fail.
"""

import os
import subprocess
import time
import uuid

import pytest

PROJECT = os.environ.get("OAF_E2E_COMPOSE_PROJECT")
DEADLINE_S = int(os.environ.get("OAF_E2E_DEADLINE_S", "60"))

pytestmark = pytest.mark.skipif(
    not PROJECT, reason="set OAF_E2E_COMPOSE_PROJECT to a running stack"
)


def psql(sql: str) -> list[list[str]]:
    """Rows of one statement, run as the cluster administrator in the stack's database."""
    out = subprocess.run(
        [
            "docker",
            "exec",
            f"{PROJECT}-postgres-1",
            "psql",
            "-U",
            "postgres",
            "-d",
            "oaf",
            "-At",
            "-F",
            "\t",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            sql,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout
    return [line.split("\t") for line in out.splitlines() if line]


def plant(tenant: uuid.UUID, trigger: uuid.UUID) -> None:
    psql(
        "BEGIN; "
        f"INSERT INTO m02_tenancy.tenants (id, name, kind, state) VALUES ('{tenant}', "
        f"'e2e-{tenant.hex[:8]}', 'standard', 'active'); "
        f"INSERT INTO oaf.tenant_links (tenant_id, state) VALUES ('{tenant}', 'active'); "
        "INSERT INTO m11_triggers.triggers (tenant_id, id, kind, target_kind, target_id, "
        f"target_version, created_by_kind, created_by_id) VALUES ('{tenant}', '{trigger}', "
        "'schedule', 'diagnostic', 'diagnostic', 1, 'user', 'usr_e2e'); "
        "INSERT INTO m11_triggers.schedules (tenant_id, trigger_id, daily_at, time_zone, "
        f"next_fire_at) VALUES ('{tenant}', '{trigger}', '00:00', 'UTC', "
        "now() + interval '1 day'); COMMIT;"
    )


# The columns M2's own suspension and deletion set beside the state (its CHECKs require them).
MARKS = {
    "suspended": "suspended_at = now(), suspended_by = 'operator'",
    "deleted": "deleted_at = now(), purge_after = now() + interval '30 days'",
}


def lifecycle(tenant: uuid.UUID, event: str, state: str) -> None:
    """What M2's suspension or deletion writes in its transaction: the event and the new state."""
    psql(
        "BEGIN; "
        "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
        f"VALUES (gen_random_uuid(), '{tenant}', '{event}', 'system', 'e2e', '{{}}'::jsonb); "
        f"UPDATE m02_tenancy.tenants SET state = '{state}', {MARKS[state]} WHERE id = '{tenant}'; "
        f"UPDATE oaf.tenant_links SET state = '{state}' WHERE tenant_id = '{tenant}'; COMMIT;"
    )


def remove(tenants: list[uuid.UUID]) -> None:
    """Everything this test planted, in one transaction: its triggers with their schedules and
    events, the lifecycle events it wrote, and the workspaces. Found by the planted ids alone."""
    ids = ", ".join(f"'{t}'" for t in tenants)
    psql(
        "BEGIN; "
        f"DELETE FROM m11_triggers.outbox WHERE tenant_id IN ({ids}); "
        f"DELETE FROM m11_triggers.schedules WHERE tenant_id IN ({ids}); "
        f"DELETE FROM m11_triggers.triggers WHERE tenant_id IN ({ids}); "
        f"DELETE FROM m02_tenancy.outbox WHERE tenant_id IN ({ids}) AND actor_id = 'e2e'; "
        f"DELETE FROM oaf.tenant_links WHERE tenant_id IN ({ids}); "
        f"DELETE FROM m02_tenancy.tenants WHERE id IN ({ids}); COMMIT;"
    )


def trigger_state(trigger: uuid.UUID) -> list[str]:
    [row] = psql(
        f"SELECT enabled, disabled_by_suspension FROM m11_triggers.triggers WHERE id = '{trigger}'"
    )
    return row


def service_addresses() -> set[str]:
    """The triggers container's addresses on its networks: where its sessions come from."""
    out = subprocess.run(
        [
            "docker",
            "inspect",
            f"{PROJECT}-triggers-1",
            "--format",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout
    return set(out.split())


def test_the_consumer_stops_a_suspended_and_a_deleted_workspaces_triggers() -> None:
    secrets = subprocess.run(
        ["docker", "exec", f"{PROJECT}-triggers-1", "ls", "/run/oaf/secrets"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout.split()
    assert "oaf_triggers_maintenance.password" in secrets
    assert "oaf_triggers_worker.password" in secrets
    assert "oaf_maint.password" not in secrets
    (suspended, s_trg), (deleted, d_trg), (bystander, b_trg) = (
        (uuid.uuid4(), uuid.uuid4()) for _ in range(3)
    )
    planted: list[uuid.UUID] = []
    try:
        for tenant, trigger in ((suspended, s_trg), (deleted, d_trg), (bystander, b_trg)):
            planted.append(tenant)
            plant(tenant, trigger)
        lifecycle(suspended, "tenancy.tenant.suspended", "suspended")
        lifecycle(deleted, "tenancy.tenant.deleted", "deleted")
        deadline = time.monotonic() + DEADLINE_S
        while time.monotonic() < deadline:
            if trigger_state(s_trg) == ["f", "t"] and trigger_state(d_trg) == ["f", "t"]:
                break
            time.sleep(2)
        assert trigger_state(s_trg) == ["f", "t"], "the suspended workspace's trigger is still on"
        assert trigger_state(d_trg) == ["f", "t"], "the deleted workspace's trigger is still on"
        assert trigger_state(b_trg) == ["t", "f"]
        events = psql(
            "SELECT trigger_id, payload->>'by' FROM m11_triggers.outbox "
            f"WHERE trigger_id IN ('{s_trg}', '{d_trg}') AND type = 'trigger.trigger.disabled' "
            "ORDER BY seq"
        )
        assert sorted(events) == sorted(
            [[str(s_trg), "tenant_suspended"], [str(d_trg), "tenant_deleted"]]
        )
        # The triggers service's own sessions, by the container's addresses: its consumer
        # applies as its own maintenance login, and none of them is the operator's.
        addresses = service_addresses()
        assert addresses, "the triggers container has no address to find its sessions by"
        quoted = ", ".join(f"'{a}'" for a in sorted(addresses))
        users = {
            r[0]
            for r in psql(
                "SELECT DISTINCT usename FROM pg_stat_activity "
                f"WHERE usename IS NOT NULL AND host(client_addr) IN ({quoted})"
            )
        }
        assert "oaf_triggers_maintenance" in users, users
        assert "oaf_maint" not in users, users
    finally:
        if planted:
            remove(planted)
