# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11: the roles that bypass the tenant wall read the columns their bodies name
(OpenAgenticFramework#229).

``oaf_purge``, ``m11_triggers_definer`` and ``m11_triggers_outbox_reader`` held ``SELECT`` on the
whole of the tables they touch: a firing's payload and a watcher's address included, which no body
reads.
Each keeps the columns its bodies name, taken from the bodies in force at this revision: the
purge's ``DELETE ... WHERE tenant_id = ...``, and for the others the conditions, joins, orderings,
``RETURNING`` lists and right-hand sides.

The purge's body does not name ``email_addresses``: its rows go with their trigger, by a foreign
key's cascade, which runs as the table's owner. So the purge reads none of it.

A later body that reads one more column grants that column in its own revision.

Only grants change: no body, no table and no row. ``REVOKE SELECT`` on a table takes any column
grant with it, so each narrow grant follows its revoke, in the migration's one transaction.

Forward only, as every revision is (ADR 0010 point 9).
"""

from alembic import op

revision = "0015_narrow_bypass_reads"
down_revision = "0014_schedule_batch_isolation"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"
# Built, not written: see 0001's module docstring.
DEFINER = SCHEMA + "_definer"
READER = SCHEMA + "_outbox_reader"

# Tables ``oaf_purge`` deletes from by tenant alone.
BY_TENANT = (
    "outbox",
    "schedules",
    "trigger_firings",
    "triggers",
    "watcher_seen",
    "watchers",
    "webhook_endpoints",
)

# (role, table, the columns it may read; none where its bodies read nothing of the table)
READS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    *(("oaf_purge", table, ("tenant_id",)) for table in BY_TENANT),
    ("oaf_purge", "email_addresses", ()),
    (
        DEFINER,
        "triggers",
        (
            "tenant_id",
            "id",
            "kind",
            "target_kind",
            "target_id",
            "target_version",
            "source_node_id",
            "enabled",
            "disabled_by_suspension",
            "max_running",
            "max_starts_per_minute",
        ),
    ),
    (
        DEFINER,
        "webhook_endpoints",
        (
            "tenant_id",
            "id",
            "trigger_id",
            "hook_token",
            "auth_mode",
            "header_key_hash",
            "secret_id",
            "response_mode",
            "timeout_s",
        ),
    ),
    (
        DEFINER,
        "schedules",
        (
            "tenant_id",
            "trigger_id",
            "cron",
            "every_minutes",
            "daily_at",
            "time_zone",
            "missed",
            "next_fire_at",
            "last_fired_slot",
        ),
    ),
    (
        DEFINER,
        "watchers",
        ("tenant_id", "trigger_id", "connection_id", "interval_s", "status", "next_poll_at"),
    ),
    (DEFINER, "watcher_seen", ("tenant_id", "trigger_id", "item_key")),
    (
        DEFINER,
        "trigger_firings",
        (
            "tenant_id",
            "id",
            "trigger_id",
            "source",
            "firing_key",
            "run_id",
            "outcome",
            "limit_hit",
            "bound_txid",
            "credential_expires_at",
            "fired_at",
            "admissions",
        ),
    ),
    (DEFINER, "email_addresses", ("tenant_id", "trigger_id", "local_part", "sender_allowlist")),
    (DEFINER, "inbound_email_settings", ("mail_domain",)),
    (READER, "outbox", ("seq", "id", "trigger_id", "type", "xact")),
)


def upgrade() -> None:
    for role, table, columns in READS:
        op.execute(f"REVOKE SELECT ON {SCHEMA}.{table} FROM {role}")
        if columns:
            op.execute(f"GRANT SELECT ({', '.join(columns)}) ON {SCHEMA}.{table} TO {role}")


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
