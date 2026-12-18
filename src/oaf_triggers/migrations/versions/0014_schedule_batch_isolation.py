# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""One schedule cannot stop every tenant's schedules (oaf-triggers#13).

**A81 ``oaf.enqueue_due_schedules()``** takes up to 500 due rows across every tenant in one call and
computes each row's next slot with ``m11_triggers.next_slot``. That function raises when a cron has
no slot inside its 401-day scan, and when the row names a time zone this server does not know. One
raising row aborted the whole call, and because the rows are taken ``ORDER BY next_fire_at``, the
same row came first on the next call and aborted that one too. No tenant's schedules fired again
until somebody found the row by hand. There was no ``EXCEPTION`` block anywhere in this chain.

Each row is now its own block. A row whose arithmetic raises is skipped, its ``next_fire_at`` is put
an hour out, and the call carries on with the rest.

**Only ``invalid_parameter_value`` is caught.** Measured on a bootstrapped database: all three
arithmetic failures raise ``22023`` -- ``next_slot: the schedule has no slot``, ``time zone "..." not
recognized``, and ``schedule_slots_on: invalid cron``. A deadlock, a serialization failure or an IO
error is not in that class and still fails the call, which is what should happen: those are facts
about the database, not about one tenant's cron, and a batch that swallowed them would skip rows
while reporting that it had run.

**The counters are restored by hand.** A plpgsql block with an ``EXCEPTION`` clause is a
subtransaction, so the row's inserts are rolled back -- but ``fired``, ``missed`` and ``limited`` are
plpgsql variables and a rollback does not touch them. A row that raised after counting itself would
otherwise leave its count standing against writes that no longer exist.

**An hour, not a day.** If the cause is transient -- a time zone this server learns in a later tz
update -- an hour gets the schedule running again within the hour. If it is permanent, the cost is
one warning an hour per bad row until somebody fixes it, which is noisy and still better than an
installation-wide stall.

**What this does not do.** The failure is reported by ``RAISE WARNING`` to the Postgres log only. The
schedule loop in ``schedules/loop.py`` reads ``fired``, ``missed`` and ``limited`` and cannot see it,
so an operator watching the service learns nothing; only somebody reading the database log does. The
result shape is pinned in oaf-api's guard manifest and the outbox event types are enumerated in
oaf-kernel's fakes, so neither could gain a field here without a paired change in another
repository. A tenant-visible event for this is worth filing separately.

Everything else is 0005's, unchanged: the selection, the order, the limit of 500, the locking, the
firing key, the rate limit and the writes. The signature and result are the same, so the function is
replaced by dropping and creating it in this migration's one transaction (the guard reads
``CREATE FUNCTION`` only), owned by M11's definer under the momentary grant (oaf-api#21) and granted
again to the trigger service's firing login alone, as 0007 left it.
"""

from alembic import op

revision = "0014_schedule_batch_isolation"
down_revision = "0013_run_now_stopped_trigger"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"
# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"
# The trigger service's firing login, which 0007 moved this function's EXECUTE to.
WORKER = "oaf_triggers_worker"

DUE_SIG = "oaf.enqueue_due_schedules()"

# A81.
DUE_SCHEDULES = """CREATE FUNCTION oaf.enqueue_due_schedules()
RETURNS TABLE (fired integer, missed integer, limited integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $enqueue_due_schedules$
DECLARE
  s record;
  following timestamptz;
  latest timestamptz;
  slot timestamptz;
  slots_missed integer;
  ran boolean;
  key text;
  counted integer;
  new_run uuid;
  public_trigger text;
  saved_fired integer;
  saved_missed integer;
  saved_limited integer;
  failed_reason text;
BEGIN
  fired := 0;
  missed := 0;
  limited := 0;
  FOR s IN
    SELECT sc.tenant_id, sc.trigger_id, sc.cron, sc.every_minutes, sc.daily_at, sc.time_zone,
           sc.missed AS policy, sc.next_fire_at, sc.last_fired_slot, t.max_starts_per_minute,
           (t.kind = 'schedule' AND t.enabled AND NOT t.disabled_by_suspension
            AND l.state IS NOT DISTINCT FROM 'active') AS live
      FROM m11_triggers.schedules sc
      JOIN m11_triggers.triggers t ON t.tenant_id = sc.tenant_id AND t.id = sc.trigger_id
      LEFT JOIN oaf.tenant_links l ON l.tenant_id = sc.tenant_id
     WHERE sc.next_fire_at <= now()
     ORDER BY sc.next_fire_at, sc.trigger_id
     LIMIT 500
       FOR UPDATE OF sc, t SKIP LOCKED
  LOOP
    saved_fired := fired;
    saved_missed := missed;
    saved_limited := limited;
    BEGIN
      public_trigger := 'trg_' || replace(s.trigger_id::text, '-', '');
      IF NOT s.live THEN
        -- Nothing fires while it is off, and it never comes back with a backlog.
        UPDATE m11_triggers.schedules sc
           SET next_fire_at = m11_triggers.next_slot(s.cron, s.every_minutes, s.daily_at,
                                                     s.time_zone, now())
         WHERE sc.tenant_id = s.tenant_id AND sc.trigger_id = s.trigger_id;
        CONTINUE;
      END IF;
      following := m11_triggers.next_slot(s.cron, s.every_minutes, s.daily_at, s.time_zone,
                                          s.next_fire_at);
      slot := NULL;
      IF following > now() AND now() - s.next_fire_at <= interval '60 seconds' THEN
        slot := s.next_fire_at;
      ELSE
        -- The platform was down at one or more slots: run once (the latest) or skip.
        slots_missed := m11_triggers.count_slots(s.cron, s.every_minutes, s.daily_at, s.time_zone,
                                                 s.next_fire_at - interval '1 second', now());
        IF s.policy = 'run_once' THEN
          latest := m11_triggers.last_slot(s.cron, s.every_minutes, s.daily_at, s.time_zone,
                                           now());
          slot := COALESCE(latest, s.next_fire_at);
        END IF;
        ran := slot IS NOT NULL;
        INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload)
        VALUES (s.tenant_id, s.trigger_id, 'trigger.schedule.missed',
                jsonb_build_object('trigger_id', public_trigger, 'slots_missed', slots_missed,
                                   'policy', s.policy, 'ran', ran));
        missed := missed + 1;
        following := m11_triggers.next_slot(s.cron, s.every_minutes, s.daily_at, s.time_zone,
                                            now());
      END IF;

      IF slot IS NOT NULL THEN
        -- The firing key is the slot (the kernel's slot_key): a slot with a row never fires again.
        key := to_char(slot AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"');
        IF NOT EXISTS (SELECT 1 FROM m11_triggers.trigger_firings f
                        WHERE f.tenant_id = s.tenant_id AND f.trigger_id = s.trigger_id
                          AND f.source = 'schedule' AND f.firing_key = key) THEN
          -- Every admission in the last minute, as A80 counts a webhook's.
          SELECT count(a.at) INTO counted
            FROM m11_triggers.trigger_firings f
           CROSS JOIN LATERAL unnest(f.admissions) AS a(at)
           WHERE f.trigger_id = s.trigger_id
             AND f.fired_at > now() - interval '1 minute'
             AND a.at > now() - interval '1 minute';
          new_run := (lpad(to_hex(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint),
                           12, '0')
                      || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14, 19))::uuid;
          IF counted >= s.max_starts_per_minute THEN
            INSERT INTO m11_triggers.trigger_firings (tenant_id, trigger_id, source, firing_key,
                                                      run_id, outcome, limit_hit, admissions, slot)
            VALUES (s.tenant_id, s.trigger_id, 'schedule', key, new_run, 'limited',
                    'max_starts_per_minute', '{}', slot);
            INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload)
            VALUES (s.tenant_id, s.trigger_id, 'trigger.trigger.limited',
                    jsonb_build_object('trigger_id', public_trigger, 'firing_key', key,
                                       'limit', 'max_starts_per_minute'));
            limited := limited + 1;
          ELSE
            INSERT INTO m11_triggers.trigger_firings (tenant_id, trigger_id, source, firing_key,
                                                      run_id, payload, slot)
            VALUES (s.tenant_id, s.trigger_id, 'schedule', key, new_run,
                    jsonb_build_object('slot', key), slot);
            PERFORM oaf.enqueue_firing_job_row(s.tenant_id, 'schedule_firing', s.trigger_id,
                                               'schedule:' || key, NULL);
            fired := fired + 1;
          END IF;
        END IF;
      END IF;

      UPDATE m11_triggers.schedules sc
         SET next_fire_at = following,
             last_fired_slot = COALESCE(slot, sc.last_fired_slot)
       WHERE sc.tenant_id = s.tenant_id AND sc.trigger_id = s.trigger_id;
    EXCEPTION WHEN invalid_parameter_value THEN
      -- The block is a subtransaction: its writes are gone, but plpgsql variables are not,
      -- so a row that raised after counting itself would leave the count standing.
      fired := saved_fired;
      missed := saved_missed;
      limited := saved_limited;
      failed_reason := SQLERRM;
      UPDATE m11_triggers.schedules sc
         SET next_fire_at = now() + interval '1 hour'
       WHERE sc.tenant_id = s.tenant_id AND sc.trigger_id = s.trigger_id;
      RAISE WARNING 'enqueue_due_schedules: % of tenant % has an unusable schedule (%). Nothing fired for it and its next attempt is in an hour. Correct its cron, interval or time zone, or stop the trigger.', public_trigger, s.tenant_id, failed_reason;
    END;
  END LOOP;
  RETURN NEXT;
END
$enqueue_due_schedules$"""

OWNED: tuple[str, ...] = (
    f"GRANT {DEFINER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {DEFINER}",
    f"SET ROLE {DEFINER}",
    f"DROP FUNCTION {DUE_SIG}",
    DUE_SCHEDULES,
    f"REVOKE EXECUTE ON FUNCTION {DUE_SIG} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {DUE_SIG} TO {WORKER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {DEFINER}",
    f"REVOKE {DEFINER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in OWNED:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
