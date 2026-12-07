# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The webhook handler reads its firing's tenant through A97 ``oaf.firing_binding(uuid)``.

The handler starts the run under the firing's bound ``job`` credential (contract M11 section 2),
and every use of a credential names its tenant beside its hash: ``scoped_transaction`` sets both,
``oaf.current_tenant()`` matches both, and an internal call forwards ``OAF-On-Behalf-Of:
<hash>;<tenant>``. A80 answers no tenant id (pinned so by oaf-api's guard), and the handler must
not take one from the request. A97 already answers the firing's tenant and trigger, read by the
definer from the firing row; this grants it to ``oaf_worker``, the login the handler's other
no-credential steps (A79, A80, A100) already run as, so the tenant comes from the database.

The grant is made as the function's owner, by 0002's momentary membership (oaf-api#21): the
migrate login takes ``SET`` on the definer role for this one statement and gives it back.

It reveals no more than A100, granted to the same login, already acts on: both are keyed on the
firing's **random** id, which only the handler and the tenant's own firing history know. A97's
body, owner and its grant to ``oaf_minting`` are unchanged.
"""

from alembic import op

revision = "0003_handler_firing_tenant"
down_revision = "0002_oaf_definers"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"
# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"
BINDING_SIG = "oaf.firing_binding(uuid)"

GRANTS: tuple[str, ...] = (f"GRANT EXECUTE ON FUNCTION {BINDING_SIG} TO oaf_worker",)

STATEMENTS: tuple[str, ...] = (
    f"GRANT {DEFINER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {DEFINER}",
    *GRANTS,
    "RESET ROLE",
    f"REVOKE {DEFINER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
