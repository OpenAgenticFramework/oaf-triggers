# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Run now on a stopped trigger (OpenAgenticFramework/OpenAgenticFramework#656).

**A14 ``oaf.enqueue_trigger_run(uuid, text)``** -- the test button and "Run now" -- refused every
trigger that was not enabled, so a person who had stopped a workflow's watchers could not start its
published version once by hand, and the page offered no way to. "Run now" is a manual start by a
person who holds ``trigger.test`` on the trigger, so a trigger **a person stopped** now runs once.
A trigger **the suspension turned off** (``disabled_by_suspension``, which is always also disabled)
is still ``trigger.disabled``: a suspended tenant starts nothing.

Everything else is 0002's, unchanged: the arguments, the caller kinds (``session``, ``api_key``),
the row taken ``FOR UPDATE`` in the caller's tenant, the firing row, the bound credential and its
expiry. The signature and result are the same, so the function is replaced by dropping and creating
it in this migration's one transaction (the guard reads ``CREATE FUNCTION`` only), owned by M11's
definer under the momentary grant (oaf-api#21) and granted again to ``oaf_app`` alone, as 0002 and
0010 do.
"""

from alembic import op

revision = "0013_run_now_stopped_trigger"
down_revision = "0012_connector_watchers"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"
# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"

# A14.
TEST_RUN = """CREATE FUNCTION oaf.enqueue_trigger_run(p_trigger uuid, p_test_key text)
RETURNS TABLE (firing_id uuid, run_id uuid, credential text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $enqueue_trigger_run$
DECLARE
  caller_tenant uuid := oaf.current_tenant();
  caller_kind text := oaf.current_credential_kind();
  trig record;
  new_firing uuid;
  new_run uuid;
BEGIN
  IF p_trigger IS NULL OR p_test_key IS NULL OR p_test_key !~ '^[A-Za-z0-9_-]{1,64}$' THEN
    RAISE EXCEPTION 'enqueue_trigger_run: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF caller_tenant IS NULL OR caller_kind IS NULL OR caller_kind NOT IN ('session', 'api_key') THEN
    RAISE EXCEPTION 'enqueue_trigger_run: not allowed' USING ERRCODE = '42501';
  END IF;
  SELECT t.tenant_id, t.id, t.disabled_by_suspension INTO trig
    FROM m11_triggers.triggers t
   WHERE t.tenant_id = caller_tenant AND t.id = p_trigger
     FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'trigger.not_found' USING ERRCODE = 'P0001';
  END IF;
  -- A person's start: a trigger a person stopped still runs once; one the suspension turned off
  -- does not.
  IF trig.disabled_by_suspension THEN
    RAISE EXCEPTION 'trigger.disabled' USING ERRCODE = 'P0001';
  END IF;
  new_run := (lpad(to_hex(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint), 12, '0')
              || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14, 19))::uuid;
  INSERT INTO m11_triggers.trigger_firings AS f (tenant_id, trigger_id, source, firing_key, run_id)
  VALUES (trig.tenant_id, trig.id, 'test', p_test_key, new_run)
  RETURNING f.id INTO new_firing;
  credential := oaf.mint_bound_job_credential('webhook_firing', new_firing);
  UPDATE m11_triggers.trigger_firings f
     SET credential_expires_at = now() + interval '10 minutes'
   WHERE f.id = new_firing;
  firing_id := new_firing;
  run_id := new_run;
  RETURN NEXT;
END
$enqueue_trigger_run$"""

TEST_RUN_SIG = "oaf.enqueue_trigger_run(uuid, text)"

OWNED: tuple[str, ...] = (
    f"GRANT {DEFINER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {DEFINER}",
    f"SET ROLE {DEFINER}",
    f"DROP FUNCTION {TEST_RUN_SIG}",
    TEST_RUN,
    f"REVOKE EXECUTE ON FUNCTION {TEST_RUN_SIG} FROM PUBLIC",
    # The test button is the administration service's, under the caller's own credential.
    f"GRANT EXECUTE ON FUNCTION {TEST_RUN_SIG} TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {DEFINER}",
    f"REVOKE {DEFINER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in OWNED:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
