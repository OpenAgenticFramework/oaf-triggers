# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The bound trigger's pinned target, for M9's triggered start (oaf-kernel#216).

**``oaf.bound_trigger_target()``** -- no argument. M9 starts a fired trigger's run under that
firing's bound ``job`` credential, and the start must run exactly the frozen version the trigger
row pins, never one the request names on its own (``StartTriggeredRunRequest.target``). M9 never
reads this module's tables (R24), and M1's binding scope holds the trigger and the firing key only,
so this definer answers the one thing M9 needs, from this module's own row:

* the trigger comes from the **calling credential's binding**, read through M1's
  ``oaf.current_job_binding()`` (granted to the definer owner by oaf-api's ``m01_identity/0037``);
  nothing the caller passes chooses it, so a job bound to trigger A can never read B's pin;
* only a **live** binding of a firing kind (``webhook_firing``, ``schedule_firing``,
  ``watcher_poll``, ``email_firing``, ``test_firing``) answers; any other credential, a revoked or
  expired one, and a plain ``job`` get no row;
* the row must be in the **caller's tenant** (``oaf.current_tenant()``), so the wall holds even
  though the owner bypasses row-level security;
* the row is taken **``FOR SHARE``**: a retarget, a republish or a delete of the trigger waits until
  the start that asked commits or rolls back. A start that read the pin therefore commits the pin
  it read before any change to it, and a start after the change reads the new one (and M9 refuses
  a request still naming the old one). ``FOR SHARE`` makes the function ``VOLATILE``; it needs the
  owner's column ``UPDATE`` on ``triggers``, which 0005 granted.

It answers ``trigger_id``, ``target_kind``, ``target_id`` and ``target_version`` -- the pin, which
is not a secret -- and never the tenant, the trigger's settings or any firing's input.

**Grant.** ``oaf_app`` alone: M9's internal listener serves ``start_triggered_run`` as that login
(oaf-orchestrator's ``settings``: "the listeners run as ``oaf_app``, the run worker as
``oaf_worker``"), and the start's transaction is the one that must hold the row. The login is
shared by every module's listeners; the body answers only for the calling credential's own live
firing binding, so another caller learns nothing it does not already hold.

Created by its owner under the momentary grant (oaf-api#21), as 0006's definers are.
"""

from alembic import op

revision = "0009_bound_trigger_target"
down_revision = "0008_outbox_api_reach"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"
# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"

BOUND_TARGET = """CREATE FUNCTION oaf.bound_trigger_target()
RETURNS TABLE (trigger_id uuid, target_kind text, target_id text, target_version integer)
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
  -- Held to commit: a change of pin waits for the start that read it.
  RETURN QUERY
    SELECT t.id, t.target_kind, t.target_id, t.target_version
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
