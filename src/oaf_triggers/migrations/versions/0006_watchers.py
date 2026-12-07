# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The credential-free sample watcher: its poll jobs and its per-item firings (oaf-triggers#3).

**A16 ``oaf.enqueue_watcher_polls()``** -- the watcher loop's one step with no credential, keyed on
the ``watchers`` rows (ruling R6). For every watcher that is due (``next_poll_at`` passed), not
``stopped``, and polls a URL (connector watchers, which name a connection, are phase 4's), across
tenants:

* a trigger that is not live (turned off, turned off by a suspension, or its tenant not
  ``active``) polls nothing and its next poll moves one interval on;
* otherwise one ``watcher_poll`` job is written through M1's **A169
  ``oaf.enqueue_firing_job_row``** with the watcher's tenant and trigger, read from the row, no
  firing key (one poll finds many items, each its own key) and no secret (the sample watcher is
  credential-free). ``oaf.dequeue_firing_job('watcher_poll')`` then hands that job a ``job``
  credential bound to it, scope ``{trigger_id}`` (oaf-api#421).

The next poll is pushed past the job's lease (15 minutes) plus one interval, so a watcher has one
poll job in flight at a time; the poll loop sets it to one interval after the poll when it
finishes. It answers a count only, never a tenant, a trigger or a URL.

**``m11_triggers.record_watcher_firing(uuid, text, jsonb)``** -- one new item's firing, called by
the poll loop as ``oaf_worker`` under the poll job's bound credential, **before** the start (the
plan's "per new item one firing (firing key = item key)"). It refuses (``42501``) unless the
credential in scope is a live ``job`` bound to a ``watcher_poll`` of **this** trigger, read through
M1's ``oaf.current_job_binding()`` (granted to the definer owner by oaf-api's
``m01_identity/0037``), so one watcher's poll credential can never fire another watcher, of its own
tenant or any other. The tenant is the credential's (``oaf.current_tenant()``), and the trigger must
be that tenant's live watcher trigger whose watcher is not ``stopped``; anything else is
``not_found``.
It takes the trigger row ``FOR UPDATE``, so the per-minute count is taken one item at a time, then:

* an item already in ``watcher_seen`` answers ``seen`` and writes nothing;
* an item with a ``started`` firing answers ``started`` (the start committed and the seen mark was
  lost): the loop records it seen and starts nothing;
* an item with a ``pending`` firing (a poll that died between its firing and its start, or between
  the start and the seen mark) answers ``start`` with **the same pre-allocated run id**, so the
  retried start is M9's same run (same firing key, same run);
* an item whose run input is over the 64 KiB event payload limit (``p_payload`` NULL) is recorded
  ``refused`` with ``response`` ``{"skipped": "item_too_large"}`` and answers ``skipped``; the
  loop marks it seen, so it never blocks the items after it;
* otherwise it is an admission, counted as A80 counts a webhook's: over ``max_starts_per_minute``
  the item's firing is recorded ``limited`` (a new row with no admission, or the earlier row left
  as it was) and ``trigger.trigger.limited`` written the first time, and the item stays unseen
  for the next poll; under it the firing is inserted (or a ``limited`` / ``abandoned`` one
  reopened) ``pending`` with its run id and the item as its input, and the answer is ``start``.

It answers the status, the run id and the trigger's two limits, never a tenant.

**Grants.** The definer owner gains ``SELECT, UPDATE (next_poll_at)`` on ``watchers`` (A16 reads
the rows and moves the one column; ``FOR UPDATE`` needs an ``UPDATE`` column) and ``SELECT`` on
``watcher_seen``. Its ``EXECUTE`` on A169 is M1's to grant (oaf-api's ``oaf/0026``). Both definers
are created by their owner under the momentary grant (oaf-api#21) and executable by ``oaf_worker``
alone.
"""

from alembic import op

revision = "0006_watchers"
down_revision = "0005_schedules_and_lifecycle"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"

# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"

# A16.
ENQUEUE_POLLS = """CREATE FUNCTION oaf.enqueue_watcher_polls()
RETURNS TABLE (enqueued integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $enqueue_watcher_polls$
DECLARE
  w record;
BEGIN
  enqueued := 0;
  FOR w IN
    SELECT wa.tenant_id, wa.trigger_id, wa.interval_s,
           (t.kind = 'watcher' AND t.enabled AND NOT t.disabled_by_suspension
            AND l.state IS NOT DISTINCT FROM 'active') AS live
      FROM m11_triggers.watchers wa
      JOIN m11_triggers.triggers t ON t.tenant_id = wa.tenant_id AND t.id = wa.trigger_id
      LEFT JOIN oaf.tenant_links l ON l.tenant_id = wa.tenant_id
     WHERE wa.next_poll_at <= now()
       AND wa.status <> 'stopped'
       AND wa.url IS NOT NULL
     ORDER BY wa.next_poll_at, wa.trigger_id
     LIMIT 500
       FOR UPDATE OF wa SKIP LOCKED
  LOOP
    IF NOT w.live THEN
      UPDATE m11_triggers.watchers wa
         SET next_poll_at = now() + make_interval(secs => w.interval_s)
       WHERE wa.tenant_id = w.tenant_id AND wa.trigger_id = w.trigger_id;
      CONTINUE;
    END IF;
    PERFORM oaf.enqueue_firing_job_row(w.tenant_id, 'watcher_poll', w.trigger_id, NULL, NULL);
    -- One poll in flight: past the job's lease, until the poll loop sets the next one.
    UPDATE m11_triggers.watchers wa
       SET next_poll_at = now() + interval '15 minutes' + make_interval(secs => w.interval_s)
     WHERE wa.tenant_id = w.tenant_id AND wa.trigger_id = w.trigger_id;
    enqueued := enqueued + 1;
  END LOOP;
  RETURN NEXT;
END
$enqueue_watcher_polls$"""

# One new item's firing, under the poll job's credential.
RECORD_FIRING = """CREATE FUNCTION m11_triggers.record_watcher_firing(p_trigger uuid,
    p_item_key text, p_payload jsonb)
RETURNS TABLE (status text, run_id uuid, max_running integer, max_starts_per_minute integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $record_watcher_firing$
DECLARE
  caller_tenant uuid := oaf.current_tenant();
  caller_kind text := oaf.current_credential_kind();
  binding record;
  trig record;
  existing record;
  counted integer;
  new_run uuid;
BEGIN
  IF p_trigger IS NULL OR p_item_key IS NULL OR p_item_key !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'record_watcher_firing: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF caller_tenant IS NULL OR caller_kind IS DISTINCT FROM 'job' THEN
    RAISE EXCEPTION 'record_watcher_firing: not allowed' USING ERRCODE = '42501';
  END IF;
  -- Only a live poll credential bound to this very trigger (oaf-api#421's binding).
  SELECT b.source_kind, b.scope, b.live INTO binding FROM oaf.current_job_binding() b;
  IF binding.source_kind IS DISTINCT FROM 'watcher_poll' OR NOT COALESCE(binding.live, false)
     OR (binding.scope ->> 'trigger_id') IS DISTINCT FROM p_trigger::text THEN
    RAISE EXCEPTION 'record_watcher_firing: not allowed' USING ERRCODE = '42501';
  END IF;
  -- The caller's own live watcher trigger, locked: one item is counted at a time.
  SELECT t.tenant_id, t.id, t.max_running, t.max_starts_per_minute INTO trig
    FROM m11_triggers.triggers t
    JOIN m11_triggers.watchers wa ON wa.tenant_id = t.tenant_id AND wa.trigger_id = t.id
    JOIN oaf.tenant_links l ON l.tenant_id = t.tenant_id
   WHERE t.tenant_id = caller_tenant
     AND t.id = p_trigger
     AND t.kind = 'watcher'
     AND t.enabled
     AND NOT t.disabled_by_suspension
     AND l.state = 'active'
     AND wa.status <> 'stopped'
     FOR UPDATE OF t;
  IF NOT FOUND THEN
    status := 'not_found';
    RETURN NEXT;
    RETURN;
  END IF;
  max_running := trig.max_running;
  max_starts_per_minute := trig.max_starts_per_minute;
  IF EXISTS (SELECT 1 FROM m11_triggers.watcher_seen s
              WHERE s.tenant_id = trig.tenant_id AND s.trigger_id = trig.id
                AND s.item_key = p_item_key) THEN
    status := 'seen';
    RETURN NEXT;
    RETURN;
  END IF;
  SELECT f.id, f.run_id, f.outcome INTO existing
    FROM m11_triggers.trigger_firings f
   WHERE f.tenant_id = trig.tenant_id
     AND f.trigger_id = trig.id
     AND f.source = 'watcher'
     AND f.firing_key = p_item_key
     FOR UPDATE;
  IF FOUND AND existing.outcome IN ('started', 'pending') THEN
    -- Started: the seen mark was lost. Pending: the same run id, so M9 answers the same run.
    status := CASE WHEN existing.outcome = 'started' THEN 'started' ELSE 'start' END;
    run_id := existing.run_id;
    RETURN NEXT;
    RETURN;
  END IF;
  IF p_payload IS NULL THEN
    -- The item's run input is over the event payload limit: skipped, with the reason, never
    -- admitted, so it holds no slot and never blocks the items after it.
    IF existing.id IS NULL THEN
      new_run := (lpad(to_hex(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint), 12, '0')
                  || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14, 19))::uuid;
      INSERT INTO m11_triggers.trigger_firings AS f (tenant_id, trigger_id, source, firing_key,
                                                     run_id, outcome, admissions, response)
      VALUES (trig.tenant_id, trig.id, 'watcher', p_item_key, new_run, 'refused', '{}',
              jsonb_build_object('skipped', 'item_too_large'));
    ELSE
      UPDATE m11_triggers.trigger_firings f
         SET outcome = 'refused', limit_hit = NULL, payload = NULL,
             response = jsonb_build_object('skipped', 'item_too_large'), updated_at = now()
       WHERE f.id = existing.id;
    END IF;
    status := 'skipped';
    RETURN NEXT;
    RETURN;
  END IF;
  -- An admission, counted as A80 counts a webhook's.
  SELECT count(a.at) INTO counted
    FROM m11_triggers.trigger_firings f
   CROSS JOIN LATERAL unnest(f.admissions) AS a(at)
   WHERE f.trigger_id = trig.id
     AND f.fired_at > now() - interval '1 minute'
     AND a.at > now() - interval '1 minute';
  IF counted >= trig.max_starts_per_minute THEN
    IF existing.id IS NULL THEN
      new_run := (lpad(to_hex(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint), 12, '0')
                  || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14, 19))::uuid;
      INSERT INTO m11_triggers.trigger_firings AS f (tenant_id, trigger_id, source, firing_key,
                                                     run_id, outcome, limit_hit, admissions)
      VALUES (trig.tenant_id, trig.id, 'watcher', p_item_key, new_run, 'limited',
              'max_starts_per_minute', '{}');
      INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload)
      VALUES (trig.tenant_id, trig.id, 'trigger.trigger.limited',
              jsonb_build_object('trigger_id', 'trg_' || replace(trig.id::text, '-', ''),
                                 'firing_key', p_item_key, 'limit', 'max_starts_per_minute'));
    END IF;
    status := 'limited';
    RETURN NEXT;
    RETURN;
  END IF;
  IF existing.id IS NULL THEN
    new_run := (lpad(to_hex(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint), 12, '0')
                || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14, 19))::uuid;
    INSERT INTO m11_triggers.trigger_firings AS f (tenant_id, trigger_id, source, firing_key,
                                                   run_id, payload)
    VALUES (trig.tenant_id, trig.id, 'watcher', p_item_key, new_run, p_payload)
    RETURNING f.run_id INTO new_run;
  ELSE
    -- A limited or abandoned item admitted again: the same row and run id.
    UPDATE m11_triggers.trigger_firings f
       SET outcome = 'pending', limit_hit = NULL, payload = p_payload,
           fired_at = now(), updated_at = now(),
           admissions = ARRAY(SELECT a FROM unnest(f.admissions) a
                               WHERE a > now() - interval '1 minute') || now()
     WHERE f.id = existing.id
    RETURNING f.run_id INTO new_run;
  END IF;
  status := 'start';
  run_id := new_run;
  RETURN NEXT;
END
$record_watcher_firing$"""

ENQUEUE_SIG = "oaf.enqueue_watcher_polls()"
RECORD_SIG = f"{SCHEMA}.record_watcher_firing(uuid, text, jsonb)"

TABLE_GRANTS: tuple[str, ...] = (
    # A16 reads the watcher rows and moves their next poll; the item firing reads what was seen.
    f"GRANT SELECT, UPDATE (next_poll_at) ON {SCHEMA}.watchers TO {DEFINER}",
    f"GRANT SELECT ON {SCHEMA}.watcher_seen TO {DEFINER}",
)

# Each definer is created by its owner, so it carries no other owner entry, and granted by it
# (0002's momentary grant, oaf-api#21).
OWNED: tuple[str, ...] = (
    f"GRANT {DEFINER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {DEFINER}",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {DEFINER}",
    f"SET ROLE {DEFINER}",
    ENQUEUE_POLLS,
    RECORD_FIRING,
    f"REVOKE EXECUTE ON FUNCTION {ENQUEUE_SIG} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {RECORD_SIG} FROM PUBLIC",
    # The watcher loop runs as the worker login: A16 with no credential, the item firing under
    # the poll job's.
    f"GRANT EXECUTE ON FUNCTION {ENQUEUE_SIG}, {RECORD_SIG} TO oaf_worker",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {DEFINER}",
    f"REVOKE CREATE ON SCHEMA oaf FROM {DEFINER}",
    f"REVOKE {DEFINER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLE_GRANTS, *OWNED):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
