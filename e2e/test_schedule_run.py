# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A schedule firing starts a real run, end to end, against a running stack (oaf-triggers#2).

Not part of ``uv run pytest`` (``testpaths`` is ``tests``): it needs a whole stack up -- the glue
repository's compose, with this repository's image as ``triggers`` and the oaf-api and
oaf-orchestrator images that carry oaf-api#421's binding and its key check -- and is run on purpose:

    OAF_E2E_COMPOSE_PROJECT=<project> uv run pytest e2e -q

It plants one workspace and one schedule trigger on the diagnostic target, as the administration
service leaves them, through the stack's own database container (the cluster administrator, the one
identity a test may plant as), with its first slot a few seconds ahead. Then nothing but the stack
acts: the triggers service's schedule loop fires the slot through A81, takes the job with the
credential M1 bound to it, and starts the run at the real orchestrator, which records the run's
scope with the real M1 under that credential; the orchestrator's worker claims the run and the
runner runs the diagnostic box. The test passes only when that run has **succeeded**, its trigger
reference names the slot, its scope exists in M1, and the job's one credential was bound to the
slot and is revoked.
"""

import json
import os
import subprocess
import time
import uuid

import pytest

PROJECT = os.environ.get("OAF_E2E_COMPOSE_PROJECT")
DEADLINE_S = int(os.environ.get("OAF_E2E_DEADLINE_S", "180"))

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


def test_a_schedule_firing_starts_a_real_run_that_succeeds() -> None:
    tenant, trigger = uuid.uuid4(), uuid.uuid4()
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
        "now() + interval '5 seconds'); COMMIT;"
    )
    deadline = time.monotonic() + DEADLINE_S
    run: list[str] | None = None
    while time.monotonic() < deadline:
        rows = psql(
            "SELECT f.firing_key, r.id, r.status, r.trigger FROM m11_triggers.trigger_firings f "
            f"LEFT JOIN m09_orchestrator.runs r ON r.id = f.run_id WHERE f.trigger_id = '{trigger}'"
        )
        if rows and rows[0][2] in ("succeeded", "failed", "cancelled", "timed_out"):
            run = rows[0]
            break
        time.sleep(3)
    assert run is not None, f"no run ended within {DEADLINE_S} s"
    key, run_id, status, reference = run
    assert status == "succeeded"
    assert json.loads(reference) == {
        "kind": "trigger",
        "id": "trg_" + trigger.hex,
        "firing_key": f"schedule:{key}",
    }
    # The scope the claim minted the run's credential from, recorded with M1 under the firing.
    assert psql(f"SELECT count(*) FROM m01_identity.run_scopes WHERE run_id = '{run_id}'") == [
        ["1"]
    ]
    # The job's one credential: bound to this slot of this trigger, revoked by the finish.
    [[kind, scope, revoked, state]] = psql(
        "SELECT c.bound_source_kind, c.bound_scope, c.revoked, q.state FROM oaf.jobs q "
        f"JOIN oaf.credentials c ON c.bound_source_id = q.id WHERE q.trigger_id = '{trigger}'"
    )
    assert (kind, revoked, state) == ("schedule_firing", "t", "done")
    assert json.loads(scope) == {"trigger_id": str(trigger), "firing_key": f"schedule:{key}"}
