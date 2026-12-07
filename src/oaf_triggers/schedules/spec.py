# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Schedule arithmetic, as this module uses it (contract M11 section 2, *Schedule*).

The rules are the kernel's (``oaf_kernel.contracts.m11_triggers``), shared with ``FakeTriggers``
so the fake and this service cannot drift: cron or a plain interval, **always with a time zone**
(``trigger.time_zone_invalid`` for a name ``zoneinfo`` does not know, ``trigger.schedule_invalid``
for any other bad shape). The administration service computes a new schedule's first slot with
``first_slot``; after that the database computes every next slot itself, in A81
(``oaf.enqueue_due_schedules``, migration ``0005``), with the same rules written in SQL, and
``tests/db/test_schedules.py`` holds the two to the same answers.

The **firing key is the slot**, the instant to the second in UTC (``slot_key``), so a restart that
recomputes a slot it already fired starts nothing. M9 is sent it with its source,
``schedule:<slot>`` (``m9_firing_key``), as a webhook's is ``delivery:<key>``, so no delivery key
can ever name a schedule slot.
"""

from datetime import datetime

from oaf_kernel.contracts.m11_triggers import (
    ScheduleSpec,
    last_slot_at_or_before,
    missed_slots,
    next_slot,
    slot_key,
)

__all__ = [
    "SCHEDULE_KEY_PREFIX",
    "first_slot",
    "last_slot_at_or_before",
    "m9_firing_key",
    "missed_slots",
    "next_slot",
    "slot_key",
]

#: The source part of the key M9 deduplicates a schedule firing on.
SCHEDULE_KEY_PREFIX = "schedule:"


def first_slot(spec: ScheduleSpec, now: datetime) -> datetime:
    """The first slot after ``now``; validates the zone and the shape on the way."""
    return next_slot(spec, now)


def m9_firing_key(row_key: str) -> str:
    """The key M9 sees for a schedule firing row's key (the slot)."""
    return SCHEDULE_KEY_PREFIX + row_key
