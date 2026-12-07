# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The bound trigger's workflow node, for M9's triggered start (oaf-orchestrator#104).

**``oaf.bound_trigger_target()``** gains ``source_node_id``. M11 keys a workflow's triggers by the
trigger node they belong to, but M9's triggered start knew only the trigger and its pin, so the
interpreter started every workflow run at the version's first trigger node: a workflow with a
schedule node then a webhook node ran the schedule branch on a webhook firing. M9 now compares the
start's ``source_node_id`` with this answer and starts the run at the node this row names, never a
node the caller names (M09 section 9 *Entry node*; README A174).

Everything else is 0009's, unchanged: no argument, the trigger from the calling credential's own
live firing binding through M1's ``oaf.current_job_binding()``, the row in the caller's tenant,
taken ``FOR SHARE`` to commit, the same owner and the one grant to ``oaf_app``. The answer is the
pin and the node id -- neither is a secret -- and never the tenant, the trigger's settings or any
firing's input. ``source_node_id`` is null for a trigger that names no node (an agent's, the
diagnostic one, and a workflow trigger made by ``createTrigger``).

A function's result columns cannot change in place, so the function is dropped and created again in
this migration's one transaction, and granted again: no caller can find it missing or open to
``PUBLIC`` between the two. Created by its owner under the momentary grant (oaf-api#21), as 0009 is.
"""

from alembic import op

revision = "0010_bound_trigger_source_node"
down_revision = "0009_bound_trigger_target"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"
# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"

BOUND_TARGET = """CREATE FUNCTION oaf.bound_trigger_target()
RETURNS TABLE (trigger_id uuid, target_kind text, target_id text, target_version integer,
               source_node_id text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $bound_trigger_target$
DECLARE
  caller_tenant uuid := oaf.current_tenant();
  binding record;
BEGIN
  IF caller_tenant IS NULL THEN
    RETURN;
  END IF;
  -- The calling credential's own binding: the trigger is never the caller's to name.
  SELECT b.source_kind, b.scope, b.live INTO binding FROM oaf.current_job_binding() b;
  IF NOT FOUND OR NOT COALESCE(binding.live, false)
     OR binding.source_kind IS NULL
     OR binding.source_kind NOT IN ('webhook_firing', 'schedule_firing', 'watcher_poll',
                                    'email_firing', 'test_firing')
     OR (binding.scope ->> 'trigger_id') IS NULL THEN
    RETURN;
  END IF;
  -- Held to commit: a change of pin or node waits for the start that read it.
  RETURN QUERY
    SELECT t.id, t.target_kind, t.target_id, t.target_version, t.source_node_id
      FROM m11_triggers.triggers t
     WHERE t.tenant_id = caller_tenant
       AND t.id = (binding.scope ->> 'trigger_id')::uuid
       FOR SHARE OF t;
END
$bound_trigger_target$"""

BOUND_TARGET_SIG = "oaf.bound_trigger_target()"

OWNED: tuple[str, ...] = (
    f"GRANT {DEFINER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {DEFINER}",
    f"SET ROLE {DEFINER}",
    f"DROP FUNCTION {BOUND_TARGET_SIG}",
    BOUND_TARGET,
    f"REVOKE EXECUTE ON FUNCTION {BOUND_TARGET_SIG} FROM PUBLIC",
    # M9's listener login, which serves the triggered start.
    f"GRANT EXECUTE ON FUNCTION {BOUND_TARGET_SIG} TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {DEFINER}",
    f"REVOKE {DEFINER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in OWNED:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
