# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""One line for a triggered start M9 refused (OpenAgenticFramework/OpenAgenticFramework#656).

The loops logged ``watcher start refused: auth.forbidden`` every poll and nothing else, so nobody
could tell which trigger, which credential or which check it was. The line now names the trigger,
the identity the start ran as (the firing's ``job`` actor), the trigger's owner (who created it),
the code and M9's reason (``details.reason``, the check that refused it). None of these is a
secret: ids and a short reason word, never the firing's input or a credential.
"""

import logging
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError

__all__ = ["log_start_refused", "owner_of"]


def owner_of(row: Any) -> str:
    """``kind:id`` of the trigger row's creator, or ``unknown`` when the row does not carry it."""
    kind = getattr(row, "created_by_kind", None)
    who = getattr(row, "created_by_id", None)
    return f"{kind}:{who}" if kind and who else "unknown"


def log_start_refused(
    logger: logging.Logger,
    source: str,
    trigger_id: str,
    ctx: TenantContext,
    owner: str,
    exc: ApiError,
) -> None:
    details = exc.details if isinstance(exc.details, dict) else {}
    reason = details.get("reason") or details.get("permission") or details.get("action") or "-"
    logger.warning(
        "%s start refused: trigger=%s identity=%s:%s owner=%s code=%s reason=%s",
        source,
        trigger_id,
        ctx.actor.kind,
        ctx.actor.id,
        owner,
        exc.code,
        reason,
    )
