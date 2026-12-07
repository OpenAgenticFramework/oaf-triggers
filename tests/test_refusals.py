# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A refused triggered start's log line (OpenAgenticFramework/OpenAgenticFramework#656)."""

import logging
from types import SimpleNamespace

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_triggers.refusals import log_start_refused, owner_of

TENANT = "ten_" + "1" * 32


def _job() -> TenantContext:
    return TenantContext(
        tenant_id=TENANT,
        actor=Actor(kind="job", id="job_" + "2" * 32),
        credential="job",
        credential_hash=SecretStr("0" * 64),
        source="system",
        request_id="req_planted",
    )


def test_the_line_names_the_trigger_identity_owner_code_and_reason(
    caplog: pytest.LogCaptureFixture,
) -> None:
    exc = ApiError("auth.forbidden", status=403, details={"reason": "not_this_firing"})
    row = SimpleNamespace(created_by_kind="user", created_by_id="usr_" + "3" * 32)
    with caplog.at_level(logging.WARNING):
        log_start_refused(logging.getLogger("t"), "watcher", "trg_x", _job(), owner_of(row), exc)
    (line,) = [r.getMessage() for r in caplog.records]
    assert line == (
        "watcher start refused: trigger=trg_x identity=job:job_"
        + "2" * 32
        + " owner=user:usr_"
        + "3" * 32
        + " code=auth.forbidden reason=not_this_firing"
    )


def test_no_details_and_no_owner_still_log_one_line(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        log_start_refused(
            logging.getLogger("t"),
            "schedule",
            "trg_y",
            _job(),
            owner_of(SimpleNamespace()),
            ApiError("auth.forbidden", status=403),
        )
    (line,) = [r.getMessage() for r in caplog.records]
    assert line.endswith("owner=unknown code=auth.forbidden reason=-")
