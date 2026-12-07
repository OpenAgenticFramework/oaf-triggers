# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's definers for the webhook path, the test button, the outbox reader and the purge.

Each is ``plpgsql``, ``SECURITY DEFINER``, ``SET search_path = pg_catalog`` and ``EXECUTE``
revoked from ``PUBLIC``, written out whole in one string literal (see the package docstring: the
guard pins each by a digest of exactly this text).

**A79 ``oaf.resolve_webhook_endpoint(text)``** -- the webhook handler's first step, with no
credential: the endpoint a URL token names, **only if it is live** (its trigger enabled and not
turned off by a suspension, its tenant ``active`` in ``oaf.tenant_links``, and a signing secret or
header key set). Anything else is no row, so the handler answers one 404 alike for an unknown
token, a disabled trigger, a suspended tenant and a webhook whose secret was never issued. It
returns what the handler needs to check the call **before parsing the body** -- the endpoint id,
the auth mode, the header key's hash or the signing secret's handle, and the response mode -- and
never a tenant id or a trigger id.

**A80 ``oaf.enqueue_webhook_firing(uuid, text, jsonb)``** -- keyed on the endpoint row, with no
credential. It takes the trigger row ``FOR UPDATE``, so the per-minute count of concurrent
deliveries is taken one at a time and cannot be overrun by a flood, and then decides:

* a firing key that already has a row (a retry with the same delivery key), holding that row
  ``FOR UPDATE``: ``started`` answers its run id and starts nothing; ``pending`` with a credential
  still live answers ``in_progress`` (the first request is in flight) and mints nothing; anything
  else (``abandoned``, ``limited``, or ``pending`` whose credential is dead) is asked
  ``oaf.firing_outcome`` first -- which revokes every credential of the firing and asks M9 whether
  the run committed -- and is then either ``started`` or **reopened in this transaction**: same
  row, same pre-allocated run id, ``reopened_txid`` set, one new credential;
* a new key (or a firing being reopened): over ``max_starts_per_minute`` it records a ``limited``
  row and answers ``limited`` with the seconds until a slot frees; otherwise it inserts the firing
  with a **pre-allocated run id** and answers ``start`` with the firing's bound ``job`` credential.
  The count is every **admission** to start in the last minute -- each insert and each reopen,
  kept per row in ``admissions`` -- whatever became of it since (abandoned, refused, turned away
  by ``max_running``): a failed start keeps its slot and a keyed retry spends another, so neither
  repeated failures nor start, abandon and retry under one key can beat the limit. A retry that
  hits it is refused and tries again next minute. Only the rows this limit itself turned away hold
  no admission (or a flood would keep the trigger shut after it ends).

Deliveries are their own key space (``source = 'delivery'``): a sender's key cannot name a
test-button firing, which is ``source = 'test'``, or a schedule slot or watcher item later.

The credential comes from M1's ``oaf.mint_bound_job_credential('webhook_firing', firing)``, which
asks A97 below whether the row was inserted or reopened in this transaction and refuses otherwise.
A delivery with no key is its own firing (``auto:`` and a random suffix).

**A97 ``oaf.firing_binding(uuid)``** -- what A95 reads: the firing's tenant and trigger, and
whether this transaction inserted or reopened it (``bound_txid``) while it is still ``pending``.

**A14 ``oaf.enqueue_trigger_run(uuid, text)``** -- the profile's test button, as ``oaf_app`` under
a session or API key credential, for an enabled trigger **of the caller's own tenant** only. It
inserts a firing with ``source = 'test'`` and the caller's key, and answers its id, its
pre-allocated run id and its bound credential, so the run starts through the same firing path as
any other.

**A100 ``oaf.firing_outcome(uuid)``** -- keyed on the firing row, with no credential. In one
transaction, holding the row ``FOR UPDATE``, it revokes every credential of the firing through
M1's ``oaf.revoke_firing_credentials`` (which waits for a start already committing under one of
them), asks M9's ``run_committed`` for the row's pre-allocated run id, and records ``started`` or
``abandoned``, clearing the payload either way (section 1: the input is kept only until the run
has started; a keyed retry brings it again). It answers **only** ``committed`` and the run id.

**A76 ``m11_triggers.read_outbox(bigint, integer)``** and **``m11_triggers.purge_tenant_rows``**:
the per-module definers every emitting, purging module has, in M18's ``0003_files`` form.

Not here, and why: ``enqueue_event_job`` (A77) needs M1's A92 grant to this module's event-job
owner, which no oaf-api revision gives yet (M18's is held back for the same reason); A81
``enqueue_due_schedules``, A89 ``on_tenant_lifecycle`` and A16 ``enqueue_watcher_polls`` are
oaf-triggers#2's and #3's.
"""

from alembic import op

revision = "0002_oaf_definers"
down_revision = "0001_triggers"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"

# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"
READER = SCHEMA + "_outbox_reader"
PURGE = "oaf_purge"

# A79.
RESOLVE = """CREATE FUNCTION oaf.resolve_webhook_endpoint(p_token text)
RETURNS TABLE (endpoint_id uuid, auth_mode text, header_key_hash text, secret_id text,
               response_mode text, timeout_s integer)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $resolve_webhook_endpoint$
BEGIN
  IF p_token IS NULL OR p_token !~ '^[A-Za-z0-9_-]{43,128}$' THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT e.id, e.auth_mode, e.header_key_hash, e.secret_id, e.response_mode, e.timeout_s
      FROM m11_triggers.webhook_endpoints e
      JOIN m11_triggers.triggers t ON t.tenant_id = e.tenant_id AND t.id = e.trigger_id
      JOIN oaf.tenant_links l ON l.tenant_id = e.tenant_id
     WHERE e.hook_token = p_token
       AND t.kind = 'webhook'
       AND t.enabled
       AND NOT t.disabled_by_suspension
       AND l.state = 'active'
       AND (e.header_key_hash IS NOT NULL OR e.secret_id IS NOT NULL);
END
$resolve_webhook_endpoint$"""

# A80.
ENQUEUE = """CREATE FUNCTION oaf.enqueue_webhook_firing(p_endpoint uuid, p_firing_key text,
    p_payload jsonb)
RETURNS TABLE (status text, firing_id uuid, run_id uuid, trigger_id uuid, credential text,
               max_running integer, retry_after_s integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $enqueue_webhook_firing$
DECLARE
  ep record;
  trig record;
  existing record;
  looked record;
  key text;
  counted integer;
  oldest timestamptz;
  new_firing uuid;
  new_run uuid;
  bearer text;
  wait_s integer;
BEGIN
  IF p_endpoint IS NULL OR (p_firing_key IS NOT NULL
     AND (p_firing_key = '' OR length(p_firing_key) > 200)) THEN
    RAISE EXCEPTION 'enqueue_webhook_firing: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT e.tenant_id, e.trigger_id INTO ep
    FROM m11_triggers.webhook_endpoints e
   WHERE e.id = p_endpoint
     AND (e.header_key_hash IS NOT NULL OR e.secret_id IS NOT NULL);
  IF NOT FOUND THEN
    status := 'not_found';
    RETURN NEXT;
    RETURN;
  END IF;
  -- The trigger row, live, locked: concurrent deliveries of one trigger count one at a time.
  SELECT t.tenant_id, t.id, t.max_running, t.max_starts_per_minute INTO trig
    FROM m11_triggers.triggers t
    JOIN oaf.tenant_links l ON l.tenant_id = t.tenant_id
   WHERE t.tenant_id = ep.tenant_id
     AND t.id = ep.trigger_id
     AND t.kind = 'webhook'
     AND t.enabled
     AND NOT t.disabled_by_suspension
     AND l.state = 'active'
     FOR UPDATE OF t;
  IF NOT FOUND THEN
    status := 'not_found';
    RETURN NEXT;
    RETURN;
  END IF;
  trigger_id := trig.id;
  max_running := trig.max_running;
  key := COALESCE(p_firing_key, 'auto:' || replace(gen_random_uuid()::text, '-', ''));

  SELECT f.id, f.run_id, f.outcome, f.credential_expires_at INTO existing
    FROM m11_triggers.trigger_firings f
   WHERE f.tenant_id = trig.tenant_id
     AND f.trigger_id = trig.id
     AND f.source = 'delivery'
     AND f.firing_key = key
     FOR UPDATE;
  IF FOUND THEN
    firing_id := existing.id;
    run_id := existing.run_id;
    IF existing.outcome = 'started' THEN
      status := 'started';
      RETURN NEXT;
      RETURN;
    END IF;
    IF existing.outcome = 'refused' THEN
      status := 'refused';
      RETURN NEXT;
      RETURN;
    END IF;
    IF existing.outcome = 'pending' AND existing.credential_expires_at IS NOT NULL
       AND existing.credential_expires_at > now() THEN
      status := 'in_progress';
      retry_after_s := GREATEST(1, LEAST(5,
        ceil(extract(epoch FROM existing.credential_expires_at - now()))::integer));
      RETURN NEXT;
      RETURN;
    END IF;
    -- Abandoned, limited, or pending with a dead credential: revoke every credential of the
    -- firing and ask whether its run committed, before anything is reopened.
    SELECT o.committed INTO looked FROM oaf.firing_outcome(existing.id) o;
    IF COALESCE(looked.committed, false) THEN
      status := 'started';
      RETURN NEXT;
      RETURN;
    END IF;
  END IF;

  -- Every admission in the window counts, whatever became of it: a firing abandoned by
  -- firing_outcome, refused, or turned away by max_running still used its slot, and a keyed
  -- retry is an admission of its own, so neither repeated failed starts nor start, abandon and
  -- retry under one key can beat the limit. A row this limit itself turned away holds no
  -- admission, or a flood of refused calls would keep the trigger shut after the flood ends.
  SELECT count(a.at), min(a.at) INTO counted, oldest
    FROM m11_triggers.trigger_firings f
   CROSS JOIN LATERAL unnest(f.admissions) AS a(at)
   WHERE f.trigger_id = trig.id
     AND f.fired_at > now() - interval '1 minute'
     AND a.at > now() - interval '1 minute';
  IF counted >= trig.max_starts_per_minute THEN
    wait_s := GREATEST(1, ceil(extract(epoch FROM oldest + interval '1 minute' - now()))::integer);
    IF existing.id IS NULL THEN
      new_run := (lpad(to_hex(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint), 12, '0')
                  || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14, 19))::uuid;
      INSERT INTO m11_triggers.trigger_firings AS f (tenant_id, trigger_id, source, firing_key,
                                                     run_id, outcome, limit_hit, admissions)
      VALUES (trig.tenant_id, trig.id, 'delivery', key, new_run, 'limited',
              'max_starts_per_minute', '{}')
      RETURNING f.id, f.run_id INTO firing_id, run_id;
    ELSE
      UPDATE m11_triggers.trigger_firings f
         SET outcome = 'limited', limit_hit = 'max_starts_per_minute', payload = NULL,
             updated_at = now()
       WHERE f.id = existing.id;
    END IF;
    INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload)
    VALUES (trig.tenant_id, trig.id, 'trigger.trigger.limited',
            jsonb_build_object('trigger_id', 'trg_' || replace(trig.id::text, '-', ''),
                               'firing_key', key, 'limit', 'max_starts_per_minute'));
    status := 'limited';
    retry_after_s := wait_s;
    RETURN NEXT;
    RETURN;
  END IF;

  IF existing.id IS NULL THEN
    new_run := (lpad(to_hex(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint), 12, '0')
                || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14, 19))::uuid;
    INSERT INTO m11_triggers.trigger_firings AS f (tenant_id, trigger_id, source, firing_key,
                                                   run_id, payload)
    VALUES (trig.tenant_id, trig.id, 'delivery', key, new_run, p_payload)
    RETURNING f.id, f.run_id INTO new_firing, new_run;
  ELSE
    -- The reopen: the same row and run id, bound to this transaction.
    UPDATE m11_triggers.trigger_firings f
       SET outcome = 'pending', limit_hit = NULL, payload = p_payload, response = NULL,
           bound_txid = pg_current_xact_id(), reopened_txid = pg_current_xact_id(),
           fired_at = now(), updated_at = now(),
           admissions = ARRAY(SELECT a FROM unnest(f.admissions) a
                               WHERE a > now() - interval '1 minute') || now()
     WHERE f.id = existing.id
    RETURNING f.id, f.run_id INTO new_firing, new_run;
  END IF;
  bearer := oaf.mint_bound_job_credential('webhook_firing', new_firing);
  UPDATE m11_triggers.trigger_firings f
     SET credential_expires_at = now() + interval '10 minutes'
   WHERE f.id = new_firing;
  status := 'start';
  firing_id := new_firing;
  run_id := new_run;
  credential := bearer;
  RETURN NEXT;
END
$enqueue_webhook_firing$"""

# A97.
BINDING = """CREATE FUNCTION oaf.firing_binding(p_firing uuid)
RETURNS TABLE (tenant_id uuid, trigger_id uuid, this_transaction boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $firing_binding$
BEGIN
  RETURN QUERY
    SELECT f.tenant_id, f.trigger_id,
           (f.outcome = 'pending' AND f.bound_txid = pg_current_xact_id())
      FROM m11_triggers.trigger_firings f
     WHERE f.id = p_firing;
END
$firing_binding$"""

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
  SELECT t.tenant_id, t.id, t.enabled INTO trig
    FROM m11_triggers.triggers t
   WHERE t.tenant_id = caller_tenant AND t.id = p_trigger
     FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'trigger.not_found' USING ERRCODE = 'P0001';
  END IF;
  IF NOT trig.enabled THEN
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

# A100.
OUTCOME = """CREATE FUNCTION oaf.firing_outcome(p_firing uuid)
RETURNS TABLE (committed boolean, run_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $firing_outcome$
DECLARE
  f record;
  found_committed boolean;
BEGIN
  IF p_firing IS NULL THEN
    RAISE EXCEPTION 'firing_outcome: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT r.id, r.run_id, r.outcome INTO f
    FROM m11_triggers.trigger_firings r
   WHERE r.id = p_firing
     FOR UPDATE;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  -- First revoke, then ask: a start already committing under a credential of this firing holds
  -- it FOR SHARE, so the revocation waits for it, and every later start fails.
  PERFORM oaf.revoke_firing_credentials(p_firing);
  IF f.outcome = 'started' THEN
    found_committed := true;
  ELSE
    found_committed := COALESCE(m09_orchestrator.run_committed(f.run_id), false);
  END IF;
  UPDATE m11_triggers.trigger_firings r
     SET outcome = CASE WHEN found_committed THEN 'started'
                        WHEN r.outcome = 'pending' THEN 'abandoned'
                        ELSE r.outcome END,
         limit_hit = CASE WHEN found_committed THEN NULL ELSE r.limit_hit END,
         payload = NULL,
         updated_at = now()
   WHERE r.id = p_firing;
  committed := found_committed;
  run_id := f.run_id;
  RETURN NEXT;
END
$firing_outcome$"""

# A76 (R10, R33, R38), the commit-safe form of M2's 0020: whole finished transactions only.
READ_OUTBOX = """CREATE FUNCTION m11_triggers.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $read_outbox$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m11_triggers.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) e;
  RETURN QUERY
    SELECT o.seq, o.id, o.type, o.xact::text::bigint
      FROM m11_triggers.outbox o
     WHERE o.xact > after_xact AND o.xact <= last_xact
     ORDER BY o.xact, o.seq;
END
$read_outbox$"""

# The grace-end purge of this module's tenant rows (ruling R16): maintenance only, refused unless
# M2 has claimed the tenant's purge. Children before their trigger rows.
PURGE_TENANT_ROWS = """CREATE FUNCTION m11_triggers.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $purge_tenant_rows$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m11_triggers.trigger_firings f WHERE f.tenant_id = p_tenant;
  DELETE FROM m11_triggers.watcher_seen s WHERE s.tenant_id = p_tenant;
  DELETE FROM m11_triggers.watchers w WHERE w.tenant_id = p_tenant;
  DELETE FROM m11_triggers.schedules s WHERE s.tenant_id = p_tenant;
  DELETE FROM m11_triggers.webhook_endpoints e WHERE e.tenant_id = p_tenant;
  DELETE FROM m11_triggers.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m11_triggers.triggers t WHERE t.tenant_id = p_tenant;
END
$purge_tenant_rows$"""

RESOLVE_SIG = "oaf.resolve_webhook_endpoint(text)"
ENQUEUE_SIG = "oaf.enqueue_webhook_firing(uuid, text, jsonb)"
BINDING_SIG = "oaf.firing_binding(uuid)"
TEST_RUN_SIG = "oaf.enqueue_trigger_run(uuid, text)"
OUTCOME_SIG = "oaf.firing_outcome(uuid)"
READ_SIG = f"{SCHEMA}.read_outbox(bigint, integer)"
PURGE_SIG = f"{SCHEMA}.purge_tenant_rows(uuid)"

#: The definers this module's function owner holds.
OWNED = (RESOLVE_SIG, ENQUEUE_SIG, BINDING_SIG, TEST_RUN_SIG, OUTCOME_SIG)
SIGNATURES = (*OWNED, READ_SIG, PURGE_SIG)

GRANTS: tuple[str, ...] = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    # The webhook handler's no-credential steps run as the worker login (M11 section 2).
    f"GRANT EXECUTE ON FUNCTION {RESOLVE_SIG}, {ENQUEUE_SIG}, {OUTCOME_SIG} TO oaf_worker",
    # The test button is the administration service's, under the caller's own credential.
    f"GRANT EXECUTE ON FUNCTION {TEST_RUN_SIG} TO oaf_app",
    # A97 is read by M1's A95 alone, which the minting role owns.
    f"GRANT EXECUTE ON FUNCTION {BINDING_SIG} TO oaf_minting",
    f"GRANT EXECUTE ON FUNCTION {READ_SIG} TO oaf_app, oaf_worker",
    # The purge: installation maintenance and oaf-api's grace-end purge login.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_files_maintenance",
    f"GRANT EXECUTE ON FUNCTION {PURGE_SIG} TO oaf_maint, oaf_files_maintenance",
)

# The momentary grant (oaf-api#21): oaf_owner holds ADMIN OPTION on each owner role, takes SET
# for the ownership change alone and gives it back. "Executable only by" the grantees above: the
# owner entry the migrate login holds while it owns a function is not carried across, because
# ``ALTER ... OWNER`` moves it to the new owner, who is the definer itself.
OWNERS: tuple[str, ...] = (
    f"GRANT {DEFINER}, {READER}, {PURGE} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {DEFINER}",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {READER}, {PURGE}",
    *(f"ALTER FUNCTION {sig} OWNER TO {DEFINER}" for sig in OWNED),
    f"ALTER FUNCTION {READ_SIG} OWNER TO {READER}",
    f"ALTER FUNCTION {PURGE_SIG} OWNER TO {PURGE}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {READER}, {PURGE}",
    f"REVOKE CREATE ON SCHEMA oaf FROM {DEFINER}",
    f"REVOKE {DEFINER}, {READER}, {PURGE} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (
        RESOLVE,
        OUTCOME,
        ENQUEUE,
        BINDING,
        TEST_RUN,
        READ_OUTBOX,
        PURGE_TENANT_ROWS,
        *GRANTS,
        *OWNERS,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
