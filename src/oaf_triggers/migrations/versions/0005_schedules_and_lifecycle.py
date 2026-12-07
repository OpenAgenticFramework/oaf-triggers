# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Schedules fire through bound firing jobs; suspension stops triggers (oaf-triggers#2).

**A81 ``oaf.enqueue_due_schedules()``** -- the schedule loop's one step with no credential, keyed on
the ``schedules`` rows. For every schedule whose ``next_fire_at`` has passed, across tenants:

* a trigger that is not live (turned off, turned off by a suspension, or its tenant not
  ``active``) fires nothing and its schedule moves on to the next slot after now, so turning it
  back on never brings a backlog;
* a slot that is **on time** (the only one due, and no more than 60 seconds late; the loop runs
  every 15) fires;
* otherwise the platform was down at one or more slots, and the **missed-run policy** applies:
  ``run_once`` fires the most recent slot, once, never once per slot slept through; ``skip`` fires
  none. Either way ``trigger.schedule.missed {trigger_id, slots_missed, policy, ran}`` is written
  and the schedule resumes from now.

A slot fires as one ``trigger_firings`` row (``source = 'schedule'``, the slot as the firing key in
the kernel's ``slot_key`` form, a pre-allocated run id) and one firing job written through M1's
**A169 ``oaf.enqueue_firing_job_row``** with kind ``schedule_firing``, the trigger and the key M9
deduplicates on (``schedule:<slot>``). ``oaf.dequeue_firing_job`` then hands that job a ``job``
credential bound to it (oaf-api#421), which is the only kind of ``job`` M1's ``record_run_scope``
and M9's ``start_triggered_run`` accept. **The firing key is the slot, so a slot never fires
twice**: a slot that already has a row is skipped, and A169 is idempotent on the same key. Over
``max_starts_per_minute`` the slot is recorded ``limited`` and ``trigger.trigger.limited`` written,
counted the way A80 counts a webhook's admissions.

The time arithmetic is the kernel's (``oaf_kernel.contracts.m11_triggers``: ``next_slot``,
``last_slot_at_or_before``), written again here because A81 takes no argument and must compute
the next slot itself: a plain interval is anchored on the epoch; ``daily_at`` is a local wall time
in the schedule's zone, a wall time that does not exist that day (a spring-forward) is skipped to
the next day, and a repeated one (a fall-back) fires at its first occurrence; a cron expression
matches every instant whose local time matches, with cron's day-of-month / day-of-week rule. The
helpers are plain functions, not definers, executable by the definer owner alone.
``tests/db/test_schedules.py`` checks them against the kernel's Python over both 2026 changes of
America/Santiago and others.

**A89 ``m11_triggers.on_tenant_lifecycle(uuid)``** -- installation maintenance, keyed on M2's outbox
row: the tenant and the type come from M2's own reader (A78), never from the caller. A suspension or
a reactivation applies only while the tenant is still in the state the event names, so a late one
cannot undo a later one; a deletion and a restore always apply, because a deletion is final for the
triggers it turned off. ``suspended`` / ``deleted`` turn every enabled trigger off with
``disabled_by_suspension``; ``reactivated`` turns exactly those back on; ``restored`` clears the
flag and turns nothing on (deletion destroyed the secrets the triggers use). Each change writes
``trigger.trigger.disabled`` / ``.enabled`` with ``by`` naming the lifecycle event.

**A97 ``oaf.firing_binding(uuid)``** is dropped and created again, its result gaining
``firing_key``: the firing's key **as M9 sees it**, ``<source>:<key>``, which is the key the
handlers already send M9 (``delivery:…``, ``test:…``). M1's A95 writes it into the credential's
scope and M9 then refuses any other key (M01 *Amendments (2026-11-17, oaf-api#420)* item 2). Its
grants are made again: ``oaf_minting`` (A95) and ``oaf_worker`` (0003).

**``lifecycle_cursor``** -- one installation row, the transaction cursor of M2's outbox the
consumer has applied up to, read and moved by the maintenance login alone (M9's 0003c shape).
"""

from alembic import op

revision = "0005_schedules_and_lifecycle"
down_revision = "0004_watcher_alert_reader"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"

# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"

CURSOR = f"""
CREATE TABLE {SCHEMA}.lifecycle_cursor (
    only_row boolean NOT NULL PRIMARY KEY DEFAULT true CHECK (only_row),
    xact bigint NOT NULL DEFAULT 0 CHECK (xact >= 0)
)
"""

# --- the schedule arithmetic (plain functions, the kernel's rules) ------------------------------

# One cron field: ``*``, ``n``, ``a-b``, ``*/n``, ``a-b/n`` and comma lists, sorted and distinct.
CRON_FIELD = """CREATE FUNCTION m11_triggers.cron_field(p_expr text, p_low integer, p_high integer)
RETURNS integer[]
LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog AS $cron_field$
DECLARE
  part text;
  body text;
  step integer;
  first_value integer;
  last_value integer;
  found integer[] := '{}';
BEGIN
  FOREACH part IN ARRAY string_to_array(p_expr, ',') LOOP
    step := 1;
    body := part;
    IF position('/' IN part) > 0 THEN
      body := split_part(part, '/', 1);
      IF split_part(part, '/', 2) !~ '^[0-9]+$' THEN
        RAISE EXCEPTION 'cron_field: invalid' USING ERRCODE = '22023';
      END IF;
      step := split_part(part, '/', 2)::integer;
    END IF;
    IF body = '*' THEN
      first_value := p_low;
      last_value := p_high;
    ELSIF body ~ '^[0-9]+-[0-9]+$' THEN
      first_value := split_part(body, '-', 1)::integer;
      last_value := split_part(body, '-', 2)::integer;
    ELSIF body ~ '^[0-9]+$' THEN
      first_value := body::integer;
      last_value := first_value;
    ELSE
      RAISE EXCEPTION 'cron_field: invalid' USING ERRCODE = '22023';
    END IF;
    IF step < 1 OR first_value < p_low OR last_value > p_high OR last_value < first_value THEN
      RAISE EXCEPTION 'cron_field: invalid' USING ERRCODE = '22023';
    END IF;
    found := found || ARRAY(SELECT generate_series(first_value, last_value, step));
  END LOOP;
  RETURN ARRAY(SELECT DISTINCT v FROM unnest(found) AS v ORDER BY v);
END
$cron_field$"""

# Every instant whose local time in the zone is exactly this wall time, earliest first: none on a
# spring-forward's gap, two in a fall-back's repeat. Offsets are read a day either side, which no
# zone's transitions come closer than.
LOCAL_INSTANTS = """CREATE FUNCTION m11_triggers.local_instants(p_day date, p_hour integer,
    p_minute integer, p_zone text)
RETURNS timestamptz[]
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $local_instants$
DECLARE
  wall timestamp := p_day + make_time(p_hour, p_minute, 0);
  guess timestamptz := wall AT TIME ZONE p_zone;
  probe timestamptz;
  candidate timestamptz;
  found timestamptz[] := '{}';
BEGIN
  FOREACH probe IN ARRAY ARRAY[guess - interval '1 day', guess, guess + interval '1 day'] LOOP
    candidate := (wall - ((probe AT TIME ZONE p_zone) - (probe AT TIME ZONE 'UTC')))
                 AT TIME ZONE 'UTC';
    IF (candidate AT TIME ZONE p_zone) = wall AND NOT (candidate = ANY (found)) THEN
      found := found || candidate;
    END IF;
  END LOOP;
  RETURN ARRAY(SELECT v FROM unnest(found) AS v ORDER BY v);
END
$local_instants$"""

# The slots of one local date, ascending: cron's day rule (both day fields restricted means OR, one
# restricted means that one governs), every matching wall time, each at every instant it occurs,
# or only its first (``daily_at``).
SLOTS_ON_DATE = """CREATE FUNCTION m11_triggers.slots_on_date(p_day date, p_zone text,
    p_minutes integer[], p_hours integer[], p_days integer[], p_months integer[],
    p_weekdays integer[], p_days_restricted boolean, p_weekdays_restricted boolean,
    p_first_only boolean)
RETURNS timestamptz[]
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $slots_on_date$
DECLARE
  day_hit boolean := extract(day FROM p_day)::integer = ANY (p_days);
  weekday_hit boolean := extract(dow FROM p_day)::integer = ANY (p_weekdays);
  hour_value integer;
  minute_value integer;
  instants timestamptz[];
  found timestamptz[] := '{}';
BEGIN
  IF NOT (extract(month FROM p_day)::integer = ANY (p_months)) THEN
    RETURN found;
  END IF;
  IF p_days_restricted AND p_weekdays_restricted THEN
    IF NOT (day_hit OR weekday_hit) THEN
      RETURN found;
    END IF;
  ELSIF p_days_restricted THEN
    IF NOT day_hit THEN
      RETURN found;
    END IF;
  ELSIF p_weekdays_restricted THEN
    IF NOT weekday_hit THEN
      RETURN found;
    END IF;
  END IF;
  FOREACH hour_value IN ARRAY p_hours LOOP
    FOREACH minute_value IN ARRAY p_minutes LOOP
      instants := m11_triggers.local_instants(p_day, hour_value, minute_value, p_zone);
      IF p_first_only THEN
        found := found || instants[1:1];
      ELSE
        found := found || instants;
      END IF;
    END LOOP;
  END LOOP;
  RETURN ARRAY(SELECT v FROM unnest(found) AS v ORDER BY v);
END
$slots_on_date$"""

# What one schedule fires on one local date: its cron fields, or its ``daily_at`` as a one-time
# cron that takes each wall time's first occurrence only.
SCHEDULE_SLOTS_ON = """CREATE FUNCTION m11_triggers.schedule_slots_on(p_cron text, p_daily_at text,
    p_zone text, p_day date)
RETURNS timestamptz[]
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $schedule_slots_on$
DECLARE
  parts text[];
BEGIN
  IF p_cron IS NOT NULL THEN
    parts := regexp_split_to_array(regexp_replace(p_cron, '^\\s+|\\s+$', '', 'g'), '\\s+');
    IF array_length(parts, 1) IS DISTINCT FROM 5 THEN
      RAISE EXCEPTION 'schedule_slots_on: invalid cron' USING ERRCODE = '22023';
    END IF;
    RETURN m11_triggers.slots_on_date(
      p_day, p_zone,
      m11_triggers.cron_field(parts[1], 0, 59), m11_triggers.cron_field(parts[2], 0, 23),
      m11_triggers.cron_field(parts[3], 1, 31), m11_triggers.cron_field(parts[4], 1, 12),
      m11_triggers.cron_field(parts[5], 0, 6), parts[3] <> '*', parts[5] <> '*', false);
  END IF;
  IF p_daily_at IS NULL OR p_daily_at !~ '^[0-2][0-9]:[0-5][0-9]$'
     OR split_part(p_daily_at, ':', 1)::integer > 23 THEN
    RAISE EXCEPTION 'schedule_slots_on: invalid daily time' USING ERRCODE = '22023';
  END IF;
  RETURN m11_triggers.slots_on_date(
    p_day, p_zone, ARRAY[split_part(p_daily_at, ':', 2)::integer],
    ARRAY[split_part(p_daily_at, ':', 1)::integer], ARRAY(SELECT generate_series(1, 31)),
    ARRAY(SELECT generate_series(1, 12)), ARRAY(SELECT generate_series(0, 6)), false, false,
    true);
END
$schedule_slots_on$"""

# The kernel's ``next_slot``: the first slot strictly after ``p_after``.
NEXT_SLOT = """CREATE FUNCTION m11_triggers.next_slot(p_cron text, p_every_minutes integer,
    p_daily_at text, p_zone text, p_after timestamptz)
RETURNS timestamptz
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $next_slot$
DECLARE
  step numeric;
  first_day date;
  offset_days integer;
  slot timestamptz;
BEGIN
  IF p_every_minutes IS NOT NULL THEN
    step := p_every_minutes * 60;
    RETURN to_timestamp((floor(extract(epoch FROM p_after) / step) + 1) * step);
  END IF;
  first_day := (p_after AT TIME ZONE p_zone)::date;
  FOR offset_days IN -1..401 LOOP
    FOREACH slot IN ARRAY m11_triggers.schedule_slots_on(p_cron, p_daily_at, p_zone,
                                                         first_day + offset_days) LOOP
      IF slot > p_after THEN
        IF p_cron IS NOT NULL AND slot > p_after + interval '400 days' THEN
          EXIT;
        END IF;
        RETURN slot;
      END IF;
    END LOOP;
  END LOOP;
  RAISE EXCEPTION 'next_slot: the schedule has no slot' USING ERRCODE = '22023';
END
$next_slot$"""

# The kernel's ``last_slot_at_or_before``: the latest slot at or before ``p_at``, or NULL.
LAST_SLOT = """CREATE FUNCTION m11_triggers.last_slot(p_cron text, p_every_minutes integer,
    p_daily_at text, p_zone text, p_at timestamptz)
RETURNS timestamptz
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $last_slot$
DECLARE
  step numeric;
  last_day date;
  offset_days integer;
  slots timestamptz[];
  i integer;
BEGIN
  IF p_every_minutes IS NOT NULL THEN
    step := p_every_minutes * 60;
    RETURN to_timestamp(floor(extract(epoch FROM p_at) / step) * step);
  END IF;
  last_day := (p_at AT TIME ZONE p_zone)::date;
  FOR offset_days IN REVERSE 1..-401 LOOP
    slots := m11_triggers.schedule_slots_on(p_cron, p_daily_at, p_zone, last_day + offset_days);
    FOR i IN REVERSE coalesce(array_length(slots, 1), 0)..1 LOOP
      IF slots[i] <= p_at THEN
        IF p_cron IS NOT NULL AND slots[i] < p_at - interval '400 days' THEN
          RETURN NULL;
        END IF;
        RETURN slots[i];
      END IF;
    END LOOP;
  END LOOP;
  RETURN NULL;
END
$last_slot$"""

# How many slots fall in (p_after, p_upto]; the window is cut to its last 400 days.
COUNT_SLOTS = """CREATE FUNCTION m11_triggers.count_slots(p_cron text, p_every_minutes integer,
    p_daily_at text, p_zone text, p_after timestamptz, p_upto timestamptz)
RETURNS integer
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $count_slots$
DECLARE
  step numeric;
  since timestamptz := GREATEST(p_after, p_upto - interval '400 days');
  day_value date;
  slot timestamptz;
  counted integer := 0;
BEGIN
  IF p_upto <= p_after THEN
    RETURN 0;
  END IF;
  IF p_every_minutes IS NOT NULL THEN
    step := p_every_minutes * 60;
    RETURN (floor(extract(epoch FROM p_upto) / step) - floor(extract(epoch FROM p_after) / step))
           ::integer;
  END IF;
  day_value := (since AT TIME ZONE p_zone)::date - 1;
  WHILE day_value <= (p_upto AT TIME ZONE p_zone)::date + 1 LOOP
    FOREACH slot IN ARRAY m11_triggers.schedule_slots_on(p_cron, p_daily_at, p_zone, day_value)
    LOOP
      IF slot > since AND slot <= p_upto THEN
        counted := counted + 1;
      END IF;
    END LOOP;
    day_value := day_value + 1;
  END LOOP;
  RETURN counted;
END
$count_slots$"""

HELPERS = (
    CRON_FIELD,
    LOCAL_INSTANTS,
    SLOTS_ON_DATE,
    SCHEDULE_SLOTS_ON,
    NEXT_SLOT,
    LAST_SLOT,
    COUNT_SLOTS,
)
HELPER_SIGNATURES = (
    f"{SCHEMA}.cron_field(text, integer, integer)",
    f"{SCHEMA}.local_instants(date, integer, integer, text)",
    f"{SCHEMA}.slots_on_date(date, text, integer[], integer[], integer[], integer[], integer[], "
    "boolean, boolean, boolean)",
    f"{SCHEMA}.schedule_slots_on(text, text, text, date)",
    f"{SCHEMA}.next_slot(text, integer, text, text, timestamptz)",
    f"{SCHEMA}.last_slot(text, integer, text, text, timestamptz)",
    f"{SCHEMA}.count_slots(text, integer, text, text, timestamptz, timestamptz)",
)

# --- the definers --------------------------------------------------------------------------------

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
  END LOOP;
  RETURN NEXT;
END
$enqueue_due_schedules$"""

# A89.
ON_TENANT_LIFECYCLE = """CREATE FUNCTION m11_triggers.on_tenant_lifecycle(p_event uuid)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $on_tenant_lifecycle$
DECLARE
  v_tenant uuid;
  v_type text;
  v_state text;
  v_changed integer := 0;
  r record;
BEGIN
  -- Installation maintenance only: a suspended or deleted tenant's credentials are refused, so no
  -- tenant credential could apply these, and no other login may.
  IF session_user <> 'oaf_maint' THEN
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

# A97, created again with the firing key M9 sees.
BINDING = """CREATE FUNCTION oaf.firing_binding(p_firing uuid)
RETURNS TABLE (tenant_id uuid, trigger_id uuid, this_transaction boolean, firing_key text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $firing_binding$
BEGIN
  RETURN QUERY
    SELECT f.tenant_id, f.trigger_id,
           (f.outcome = 'pending' AND f.bound_txid = pg_current_xact_id()),
           f.source || ':' || f.firing_key
      FROM m11_triggers.trigger_firings f
     WHERE f.id = p_firing;
END
$firing_binding$"""

DUE_SIG = "oaf.enqueue_due_schedules()"
LIFECYCLE_SIG = f"{SCHEMA}.on_tenant_lifecycle(uuid)"
BINDING_SIG = "oaf.firing_binding(uuid)"

TABLE_GRANTS: tuple[str, ...] = (
    f"REVOKE ALL ON {SCHEMA}.lifecycle_cursor FROM PUBLIC",
    # The consumer's apply half: the maintenance login reads and moves the cursor, and calls A89.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_maint",
    f"GRANT SELECT, UPDATE ON {SCHEMA}.lifecycle_cursor TO oaf_maint",
    # A81 reads the schedules and moves their two cursor columns; A89 turns triggers off and on.
    f"GRANT SELECT, UPDATE (next_fire_at, last_fired_slot) ON {SCHEMA}.schedules TO {DEFINER}",
    f"GRANT UPDATE (enabled, disabled_by_suspension) ON {SCHEMA}.triggers TO {DEFINER}",
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in HELPER_SIGNATURES),
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO {DEFINER}" for sig in HELPER_SIGNATURES),
)

# Each definer is created as its owner, so it carries no other owner entry, and granted by it
# (0002's momentary grant, oaf-api#21).
OWNED: tuple[str, ...] = (
    f"DROP FUNCTION {BINDING_SIG}",
    f"GRANT {DEFINER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {DEFINER}",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {DEFINER}",
    f"SET ROLE {DEFINER}",
    DUE_SCHEDULES,
    ON_TENANT_LIFECYCLE,
    BINDING,
    f"REVOKE EXECUTE ON FUNCTION {DUE_SIG} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {LIFECYCLE_SIG} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {BINDING_SIG} FROM PUBLIC",
    # The schedule loop's no-credential step runs as the worker login.
    f"GRANT EXECUTE ON FUNCTION {DUE_SIG} TO oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {LIFECYCLE_SIG} TO oaf_maint",
    # A97: M1's A95 (the minting role) and the webhook handler (0003).
    f"GRANT EXECUTE ON FUNCTION {BINDING_SIG} TO oaf_minting, oaf_worker",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {DEFINER}",
    f"REVOKE CREATE ON SCHEMA oaf FROM {DEFINER}",
    f"REVOKE {DEFINER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (
        CURSOR,
        f"INSERT INTO {SCHEMA}.lifecycle_cursor (only_row, xact) VALUES (true, 0)",
        *HELPERS,
        *TABLE_GRANTS,
        *OWNED,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
