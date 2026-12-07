# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's outbox reader out of the API login's reach (oaf-triggers#27; oaf-api#460, oaf-api#464).

**A76, ``m11_triggers.read_outbox(bigint, integer)``**, is a definer owned by
``m11_triggers_outbox_reader``, which bypasses row-level security, and it filters by no tenant: it
reads every tenant's event ids, types and stopped-watcher ids. 0002 granted it to ``oaf_app`` as
well as ``oaf_worker``, and 0004 granted it again the same way. 0004's body refuses every session
user but ``oaf_worker``, so the API login was already turned away at run time, but only by that
gate: the grant itself still let a tenant session call a definer that reads across tenants.
oaf-api#464 made every oaf-api module's A76 and A77 the event worker's alone; this is the same
change for M11, whose migrations live here.

This revision takes ``EXECUTE`` on A76 from ``oaf_app``. Nothing else changes:

* the body is untouched (0004's), gate included, so the guard's body digest for 0004 still holds;
* ``oaf_worker`` keeps its grant: the module event worker (oaf-api's ``events/worker.py``,
  ``m11_triggers/events.py``) is A76's only caller, on that login;
* **A77, ``m11_triggers.enqueue_event_job(uuid, text)``**, was written for ``oaf_worker`` alone
  (0004) and is not granted to ``oaf_app``, so there is nothing to revoke.

The revoke is made by the reader's owner, the grantor of 0004's grant (a revoke by anyone else
would leave that grant in place), under the momentary grant (oaf-api#21), as 0004 took it. The
owner already holds ``USAGE`` on this schema (0001), so no schema grant changes.
"""

from alembic import op

revision = "0008_outbox_api_reach"
down_revision = "0007_triggers_logins"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"
# Built, not written: see 0001's docstring.
READER = SCHEMA + "_outbox_reader"
READ_SIG = f"{SCHEMA}.read_outbox(bigint, integer)"

STATEMENTS: tuple[str, ...] = (
    f"GRANT {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {READER}",
    f"REVOKE EXECUTE ON FUNCTION {READ_SIG} FROM oaf_app",
    "RESET ROLE",
    f"REVOKE {READER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
