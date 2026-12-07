# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""oaf-triggers' own logins (oaf-triggers#24; coordinator ruling: triggers gets its own logins).

Until this revision the tenancy lifecycle consumer applied A89 as ``oaf_maint``, whose password is
printed once and stored nowhere (ADR 0010 point 7a), so on a real install it never started; and the
schedule and watcher loops ran A81 and A16 and took their firing jobs as ``oaf_worker``, which four
services share. oaf-api's bootstrap now creates two logins with password files (oaf-api's
``oaf/0027``):

* **``oaf_triggers_maintenance``**, the consumer's apply half. **A89 is replaced in place** with one
  change: the session user it admits is this login, so ``oaf_maint`` and every other login are
  refused (42501). ``EXECUTE`` on it and ``SELECT, UPDATE`` on ``lifecycle_cursor``, and ``USAGE``
  on the schema. ``oaf_maint`` keeps 0005's grants (oaf-api#406 ruling 2: it is the operator's
  login and owns everything through its memberships either way), but A89's body refuses it.
* **``oaf_triggers_worker``**, the schedule and watcher loops'. ``EXECUTE`` on A81, A16
  ``oaf.enqueue_watcher_polls()`` and ``m11_triggers.record_watcher_firing(uuid, text, jsonb)``,
  each moved from ``oaf_worker``; the firing-job dequeue and finish are oaf-api's (``oaf/0027``).
  Under a firing job's credential the loops read the firing, its trigger and the watcher, record
  the outcome with its event, mark items seen and record the poll's state, so it gets exactly
  0001's grants for those statements: ``SELECT`` on ``triggers`` and ``trigger_firings``,
  ``UPDATE`` of the outcome columns of ``trigger_firings``, ``SELECT`` and ``UPDATE`` of the poll
  columns of ``watchers``, ``SELECT, INSERT`` on ``watcher_seen``, ``INSERT`` of an event into the
  outbox. The walls apply to it as to any login; it does not bypass them.

``oaf_worker`` keeps what the webhook handler and the consumer's read half use (0001-0003, A76).
Each definer grant is made by its owner under the momentary grant (oaf-api#21).
"""

from alembic import op

revision = "0007_triggers_logins"
down_revision = "0006_watchers"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"

# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"
MAINTENANCE = "oaf_triggers_maintenance"
WORKER = "oaf_triggers_worker"

# A89, 0005's body; the session user it admits is the trigger service's maintenance login.
ON_TENANT_LIFECYCLE = """CREATE OR REPLACE FUNCTION m11_triggers.on_tenant_lifecycle(p_event uuid)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $on_tenant_lifecycle$
DECLARE
  v_tenant uuid;
  v_type text;
  v_state text;
  v_changed integer := 0;
  r record;
BEGIN
  -- Installation maintenance only, as the trigger service's own maintenance login
  -- (oaf-triggers#24): a suspended or deleted tenant's credentials are refused, so no tenant
  -- credential could apply these, and no other login may, ``oaf_maint`` included.
  IF session_user <> 'oaf_triggers_maintenance' THEN
    RAISE EXCEPTION 'on_tenant_lifecycle: only installation maintenance may apply an event'
      USING ERRCODE = '42501';
  END IF;
  IF p_event IS NULL THEN
    RAISE EXCEPTION 'on_tenant_lifecycle: invalid argument' USING ERRCODE = '22023';
  END IF;
  -- The tenant and the type come from M2's row (A78), never from the caller.
  SELECT e.tenant_id, e.event_type INTO v_tenant, v_type
    FROM m02_tenancy.tenant_lifecycle_event(p_event) AS e;
  IF v_tenant IS NULL THEN
    RAISE EXCEPTION 'on_tenant_lifecycle: the event names no tenant' USING ERRCODE = '22023';
  END IF;
  -- Applied only while the tenant is still in the state the event names, read from M1's authority
  -- copy: a late suspension must not turn off what a later reactivation turned on.
  SELECT l.state INTO v_state FROM oaf.tenant_links AS l WHERE l.tenant_id = v_tenant;

  IF v_type IN ('suspended', 'deleted') THEN
    -- A deletion is final whatever came after it (a restore turns nothing back on), so it always
    -- applies; a suspension applies only while the tenant is still suspended.
    IF v_type = 'suspended' AND v_state IS DISTINCT FROM 'suspended' THEN
      RETURN 0;
    END IF;
    FOR r IN
      UPDATE m11_triggers.triggers t
         SET enabled = false, disabled_by_suspension = true, updated_at = now()
       WHERE t.tenant_id = v_tenant AND t.enabled
      RETURNING t.id
    LOOP
      INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload)
      VALUES (v_tenant, r.id, 'trigger.trigger.disabled',
              jsonb_build_object('trigger_id', 'trg_' || replace(r.id::text, '-', ''),
                                 'by', 'tenant_' || v_type));
      v_changed := v_changed + 1;
    END LOOP;
  ELSIF v_type = 'reactivated' THEN
    IF v_state IS DISTINCT FROM 'active' THEN
      RETURN 0;
    END IF;
    FOR r IN
      UPDATE m11_triggers.triggers t
         SET enabled = true, disabled_by_suspension = false, updated_at = now()
       WHERE t.tenant_id = v_tenant AND t.disabled_by_suspension
      RETURNING t.id
    LOOP
      INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload)
      VALUES (v_tenant, r.id, 'trigger.trigger.enabled',
              jsonb_build_object('trigger_id', 'trg_' || replace(r.id::text, '-', ''),
                                 'by', 'tenant_reactivated'));
      v_changed := v_changed + 1;
    END LOOP;
  ELSIF v_type = 'restored' THEN
    -- Restore switches nothing back on (deletion destroyed the secrets the triggers use), so it
    -- only clears the mark, and always: a mark left behind would let a later reactivation turn
    -- on a trigger the deletion turned off.
    UPDATE m11_triggers.triggers t
       SET disabled_by_suspension = false, updated_at = now()
     WHERE t.tenant_id = v_tenant AND t.disabled_by_suspension;
    GET DIAGNOSTICS v_changed = ROW_COUNT;
  ELSE
    RAISE EXCEPTION 'on_tenant_lifecycle: not a lifecycle event' USING ERRCODE = '22023';
  END IF;
  RETURN v_changed;
END
$on_tenant_lifecycle$"""

DUE_SIG = "oaf.enqueue_due_schedules()"
LIFECYCLE_SIG = f"{SCHEMA}.on_tenant_lifecycle(uuid)"
# 0006's watcher definers (oaf-triggers#3), granted there to oaf_worker.
WATCHER_SIGS = ("oaf.enqueue_watcher_polls()", f"{SCHEMA}.record_watcher_firing(uuid, text, jsonb)")

TABLE_GRANTS: tuple[str, ...] = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {MAINTENANCE}, {WORKER}",
    # The consumer's apply half reads and moves the cursor.
    f"GRANT SELECT, UPDATE ON {SCHEMA}.lifecycle_cursor TO {MAINTENANCE}",
    # The schedule loop, under a firing job's credential: the firing and its trigger, the outcome,
    # its event (0001's grants to the worker login, for this loop's statements alone).
    f"GRANT SELECT ON {SCHEMA}.triggers TO {WORKER}",
    f"GRANT SELECT, UPDATE (outcome, limit_hit, payload, updated_at) "
    f"ON {SCHEMA}.trigger_firings TO {WORKER}",
    f"GRANT INSERT (tenant_id, trigger_id, type, payload) ON {SCHEMA}.outbox TO {WORKER}",
    # The watcher loop, under a poll job's credential: the watcher and its poll state, the items
    # it has seen (0001's grants to the worker login, for that loop's statements alone).
    f"GRANT SELECT, UPDATE (status, failures, next_poll_at, last_poll_at, last_error) "
    f"ON {SCHEMA}.watchers TO {WORKER}",
    f"GRANT SELECT, INSERT ON {SCHEMA}.watcher_seen TO {WORKER}",
)

OWNED: tuple[str, ...] = (
    f"GRANT {DEFINER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {DEFINER}",
    f"SET ROLE {DEFINER}",
    ON_TENANT_LIFECYCLE,
    f"GRANT EXECUTE ON FUNCTION {LIFECYCLE_SIG} TO {MAINTENANCE}",
    # A81 moves to the schedule loop's own login.
    f"GRANT EXECUTE ON FUNCTION {DUE_SIG} TO {WORKER}",
    f"REVOKE EXECUTE ON FUNCTION {DUE_SIG} FROM oaf_worker",
    # And the watcher loop's two definers.
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO {WORKER}" for sig in WATCHER_SIGS),
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM oaf_worker" for sig in WATCHER_SIGS),
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {DEFINER}",
    f"REVOKE {DEFINER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLE_GRANTS, *OWNED):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
