# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's outbox reader names the stopped watcher, and the event-job definer (oaf-triggers#16).

M13 raises ``watcher_stopped`` when M11 writes ``trigger.watcher.stopped`` (contract M13 section 4
*Consumed*; oaf-api#423). The module event worker reaches M11's events only through M11's own
definers (rulings R33, R38): it needs the watcher's id beside each such event, and a definer that
queues a job for one event. Neither existed, so the alert could not fire.

**A76, ``m11_triggers.read_outbox(bigint, integer)``** -- replaced. Still whole finished
transactions only (0002), now returning ``(seq, event_id, event_type, subject_id, xact)``:

* ``subject_id`` is the stopped watcher's id (oaf-api#423 ruling 1): ``trg_`` and the 32 hex digits
  of the event row's own ``trigger_id`` column, only for ``trigger.watcher.stopped``; NULL for
  every other type. A watcher is a trigger (contract M11 section 1), so its id is the trigger's,
  which is also the prefix M13's subject check holds a ``watcher`` subject to.
* It is read from the row's ``trigger_id`` column, never from the payload, which the body does not
  name at all. No payload, actor or time leaves.
* The body refuses every ``session_user`` but ``oaf_worker`` before reading anything, so a
  tenant-facing login cannot read every tenant's events. ``EXECUTE`` is given again exactly as
  0002 gave it (``oaf_app`` and ``oaf_worker``): oaf-api's guard keeps a replaced definer's grants
  across the replacement, and an install between oaf-api's migrate pass and this revision would
  otherwise read a narrowed grant as drift. The gate in the body is what refuses ``oaf_app``.

It is dropped and created again by its owner, under the momentary grant (oaf-api#21), because its
result type changes -- as M3's ``0018_outbox_secret_ids`` did. The owner already holds ``SELECT`` on
the outbox (0001), so no table grant changes.

**A77, ``m11_triggers.enqueue_event_job(uuid, text)``** -- one ``job`` per consumer and event, the
tenant taken from M11's own outbox row and handed to M1's ``oaf.enqueue_event_job_row`` (A92),
never from the caller. Owner ``m11_triggers_event_jobs``, with ``USAGE`` on this schema and
``SELECT (id, tenant_id)`` on the outbox; its ``EXECUTE`` on A92 and ``USAGE`` on schema ``oaf``
are M1's to grant (oaf-api's paired change, ``m01_identity/0034``). ``EXECUTE`` to ``oaf_worker``
alone, and the body refuses every other login, as the reader's does.
"""

from alembic import op

revision = "0004_watcher_alert_reader"
down_revision = "0003_handler_firing_tenant"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"
# Built, not written: see 0001's docstring.
READER = SCHEMA + "_outbox_reader"
EVENT_JOBS = SCHEMA + "_event_jobs"
#: The one login that may call either definer.
WORKER = "oaf_worker"

READ_SIG = f"{SCHEMA}.read_outbox(bigint, integer)"
ENQUEUE_SIG = f"{SCHEMA}.enqueue_event_job(uuid, text)"

# A76 (R10, R33, R38; oaf-api#423 ruling 1), 0002's commit-safe body plus the gate and the subject.
READ_OUTBOX = """CREATE FUNCTION m11_triggers.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, subject_id text, xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $read_outbox$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'read_outbox: the module event worker only' USING ERRCODE = '42501';
  END IF;
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m11_triggers.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) e;
  RETURN QUERY
    SELECT o.seq, o.id, o.type,
           CASE WHEN o.type = 'trigger.watcher.stopped'
                THEN 'trg_' || replace(o.trigger_id::text, '-', '') END,
           o.xact::text::bigint
      FROM m11_triggers.outbox o
     WHERE o.xact > after_xact AND o.xact <= last_xact
     ORDER BY o.xact, o.seq;
END
$read_outbox$"""

# A77 (R33, R38): the tenant from M11's own outbox row, never from the caller. ``id`` is unique on
# the outbox, so one row or none.
ENQUEUE_EVENT_JOB = """CREATE FUNCTION m11_triggers.enqueue_event_job(p_event uuid,
    p_consumer text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $enqueue_event_job$
DECLARE
  event_tenant uuid;
BEGIN
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'enqueue_event_job: the module event worker only' USING ERRCODE = '42501';
  END IF;
  SELECT o.tenant_id INTO event_tenant FROM m11_triggers.outbox o WHERE o.id = p_event;
  IF event_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
  END IF;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$enqueue_event_job$"""

GRANTS: tuple[str, ...] = (
    f"REVOKE EXECUTE ON FUNCTION {ENQUEUE_SIG} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {ENQUEUE_SIG} TO {WORKER}",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {EVENT_JOBS}",
    f"GRANT SELECT (id, tenant_id) ON {SCHEMA}.outbox TO {EVENT_JOBS}",
)

# The reader, by its owner: dropped and created again because its result type changes. The
# momentary grant (oaf-api#21) is taken for the change and given back, as M3's 0018 takes it.
READER_STATEMENTS: tuple[str, ...] = (
    f"GRANT {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {READER}",
    f"SET ROLE {READER}",
    f"DROP FUNCTION {READ_SIG}",
    READ_OUTBOX,
    f"REVOKE EXECUTE ON FUNCTION {READ_SIG} FROM PUBLIC",
    # As 0002 granted it; the body refuses every login but the worker (see the docstring).
    f"GRANT EXECUTE ON FUNCTION {READ_SIG} TO oaf_app, {WORKER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {READER}",
    f"REVOKE {READER} FROM oaf_owner",
)

# The event-job definer is created by the migrate login and handed to its owner, as 0002 hands its
# definers over.
OWNERS: tuple[str, ...] = (
    f"GRANT {EVENT_JOBS} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {EVENT_JOBS}",
    f"ALTER FUNCTION {ENQUEUE_SIG} OWNER TO {EVENT_JOBS}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {EVENT_JOBS}",
    f"REVOKE {EVENT_JOBS} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*READER_STATEMENTS, ENQUEUE_EVENT_JOB, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
