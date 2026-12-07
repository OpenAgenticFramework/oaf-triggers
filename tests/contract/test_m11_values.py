# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The numbers the schema enforces are the kernel's (contract M11, P2-G12).

The schema's CHECKs and the definers' limits are written out as SQL, so nothing ties them to
``oaf_kernel.contracts.m11_triggers`` except this file. Run by the kernel contract job against
every kernel commit, so a kernel that moves a range turns this red rather than leaving the database
enforcing the old one.
"""

import importlib
import re

from oaf_kernel.contracts import m11_triggers as m11

V1 = importlib.import_module("oaf_triggers.migrations.versions.0001_triggers")
V2 = importlib.import_module("oaf_triggers.migrations.versions.0002_oaf_definers")

TRIGGERS = next(t for t in V1.TABLES if "TABLE m11_triggers.triggers" in t)
ENDPOINTS = next(t for t in V1.TABLES if "TABLE m11_triggers.webhook_endpoints" in t)
WATCHERS = next(t for t in V1.TABLES if "TABLE m11_triggers.watchers" in t)
FIRINGS = next(t for t in V1.TABLES if "TABLE m11_triggers.trigger_firings" in t)


def test_per_trigger_limits() -> None:
    low, high = m11.MAX_RUNNING_RANGE
    assert f"DEFAULT {m11.MAX_RUNNING_DEFAULT} CHECK (max_running BETWEEN {low} AND {high})" in (
        TRIGGERS
    )
    low, high = m11.MAX_STARTS_PER_MINUTE_RANGE
    assert f"DEFAULT {m11.MAX_STARTS_PER_MINUTE_DEFAULT}" in TRIGGERS
    assert f"CHECK (max_starts_per_minute BETWEEN {low} AND {high})" in TRIGGERS


def test_with_result_timeout() -> None:
    assert (
        f"DEFAULT {m11.WITH_RESULT_TIMEOUT_DEFAULT_S} "
        f"CHECK (timeout_s BETWEEN 1 AND {m11.WITH_RESULT_TIMEOUT_MAX_S})"
    ) in ENDPOINTS


def test_watcher_interval_floor() -> None:
    assert f"CHECK (interval_s >= {m11.WATCHER_MIN_INTERVAL_S})" in WATCHERS


def test_firing_credential_lifetime() -> None:
    minutes = int(m11.FIRING_CREDENTIAL_MAX_LIFETIME.total_seconds() // 60)
    for body in (V2.ENQUEUE, V2.TEST_RUN):
        assert f"now() + interval '{minutes} minutes'" in body


def test_outcomes_kinds_and_targets() -> None:
    def literal_set(text: str, column: str) -> set[str]:
        found = re.search(rf"{column} IN \(([^)]*)\)", text)
        assert found is not None, column
        return {v.strip().strip("'") for v in found.group(1).split(",")}

    assert literal_set(FIRINGS, "outcome") == set(m11.FiringOutcome.__args__)
    assert literal_set(TRIGGERS, "kind") == set(m11.TriggerKind.__args__)
    assert literal_set(TRIGGERS, "target_kind") == set(m11.TargetKind.__args__)
    assert literal_set(ENDPOINTS, "auth_mode") == set(m11.AuthMode.__args__)
    assert literal_set(ENDPOINTS, "response_mode") == set(m11.ResponseMode.__args__)
    assert literal_set(WATCHERS, "source") == set(m11.WatcherSource.__args__)
    assert literal_set(WATCHERS, "status") == set(m11.WatcherStatus.__args__)


V11 = importlib.import_module("oaf_triggers.migrations.versions.0011_inbound_email")


def test_inbound_email_bounds() -> None:
    """A17 and the address table write the kernel's numbers as literals (the guard's reader takes
    no f-string), so they are tied to the kernel here."""
    assert m11.INBOUND_EMAIL_MAX_BYTES == V11.MAX_MESSAGE_BYTES
    assert f"octet_length(p_message) > {m11.INBOUND_EMAIL_MAX_BYTES}" in V11.ENQUEUE
    assert f"length(p_firing_key) > {V11.MAX_KEY}" in V11.ENQUEUE
    length = m11.INBOUND_EMAIL_LOCAL_PART_LENGTH
    assert set(m11.INBOUND_EMAIL_LOCAL_PART_ALPHABET) == set("abcdefghijklmnopqrstuvwxyz234567")
    assert V11.LOCAL_PART == f"^[a-z2-7]{{{length}}}$"
    for body in (V11.RESOLVE, V11.ENQUEUE):
        assert f"'^[a-z2-7]{{{length}}}$'" in body
