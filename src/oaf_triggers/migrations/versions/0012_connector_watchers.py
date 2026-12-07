# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Connector watchers: a watcher that polls a connection, and A16 enqueueing one (oaf-triggers#7).

Contract M11 section 1 ``watchers``, section 2 *Connector watchers* (**P4S-30**, Gaps G16). The
sample watcher polls a URL with no credential; a connector watcher polls a service's API with a
connection's secret, so three things in the schema have to change.

* **``watchers.source`` admits the two kinds that have pollers.** ``0001``'s check allowed ``rss``
  and ``http_poll``; it now also allows ``gmail.new_message`` and ``github.new_issue``.
  **``imap.new_message`` is deliberately not admitted**: P4S-30 rules it out for this phase (every
  poll goes through M10's HTTP egress proxy, R8, and no IMAP egress route exists), the
  administration service answers ``watcher.kind_unavailable`` for it, and the database agreeing
  means a row for it cannot be written by any path, including a hand-written one. When an IMAP
  egress route is designed, a revision adds it here and the service's
  ``UNAVAILABLE_WATCHER_KINDS`` loses the entry.
* **``watchers.connection_id`` becomes a ``uuid``** (it was ``text``, written before any path
  could fill it), because A169 takes one. See the statement's own comment for why the column is
  retyped rather than the call cast.
* **``watchers.params``** holds the kind's own parameters — Gmail ``{query?}``, GitHub
  ``{repository, labels?}`` — as a JSON **object**, never a secret and never a URL. ``{}`` by
  default, which is what every existing row gets and what a sample watcher keeps.
* **A16 ``oaf.enqueue_watcher_polls()`` stops skipping connection watchers**, and passes the
  connection into the job so the poll's credential is bound to it. Two changes in its body:
  ``AND wa.url IS NOT NULL`` goes, and the call becomes A169's **six**-argument form
  (``oaf/0032``), whose sixth parameter is the connection. The connection comes from this module's
  own ``watchers`` row, never from a caller — which is what makes M5's
  ``get_watcher_connection`` able to answer for it (oaf-api#566: it reads the connection out of the
  credential's binding and compares).

**The grant is re-made to ``oaf_triggers_worker``, not to ``oaf_worker``.** ``0006`` granted A16
to the platform worker and ``0007`` moved it to this service's own firing login; the drop below
takes whatever grant exists with it, so re-granting the pre-``0007`` role would quietly undo that
move. oaf-api's guard pins the grantee, so this is also what keeps that pin true.

**This revision therefore requires an ``oaf-api`` whose chain carries ``oaf/0032`` and
``oaf/0033``** — the six-argument A169 and its grant. ``ci/oaf-api-image`` is re-pinned in the same
pull request for exactly that reason; against an older image the call does not resolve and this
migration fails, which is the loud failure rather than a silent one.

Nothing here widens what a poll may read. The credential is still minted by
``oaf.dequeue_firing_job`` from the job row, its scope still names the trigger, and the only new
thing in it is the connection this module already knew.
"""

from alembic import op

revision = "0012_connector_watchers"
down_revision = "0011_inbound_email"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"

# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"

ENQUEUE_SIG = "oaf.enqueue_watcher_polls()"

#: The login the schedule and watcher loops run as (``0007``). **Not ``oaf_worker``**: ``0007``
#: moved A16 off it deliberately, so re-granting the platform worker here would restore a grant
#: that revision removed on purpose -- which is what the drop below made possible to get wrong.
WORKER = "oaf_triggers_worker"

#: The kinds a watcher row may name: the sample watcher's two sources and the two connector kinds
#: that have pollers. ``imap.new_message`` is not one of them (module docstring).
SOURCES = ("rss", "http_poll", "gmail.new_message", "github.new_issue")

TABLE = (
    # **``connection_id`` becomes a ``uuid``.** ``0001`` declared it ``text`` before anything could
    # write one, and the definer it now feeds (A169, ``oaf/0032``) takes a ``uuid``: a ``text``
    # argument matches no overload of it, so A16 fails at runtime with "function
    # oaf.enqueue_firing_job_row(uuid, unknown, uuid, unknown, unknown, text) does not exist".
    # Casting at the call site would have worked and would have left a column whose type does not
    # say what it holds, for the next writer to put a ``conn_…`` handle in.
    #
    # **No row can be carrying anything**: every path that writes a watcher refused a connection
    # until this revision's service change (``refuse_unserved_watcher`` refused every connector
    # source and every plain source naming a connection), and ``0001``'s
    # ``num_nonnulls(url, connection_id) = 1`` means each existing row has a URL and a NULL here.
    # ``USING`` therefore converts nothing -- and if an installation does somehow hold a value this
    # cannot read, the migration fails loudly rather than dropping it.
    f"ALTER TABLE {SCHEMA}.watchers ALTER COLUMN connection_id TYPE uuid USING connection_id::uuid",
    f"ALTER TABLE {SCHEMA}.watchers DROP CONSTRAINT watchers_source_check",
    f"ALTER TABLE {SCHEMA}.watchers ADD CONSTRAINT watchers_source_check CHECK (source IN ("
    + ", ".join(f"'{source}'" for source in SOURCES)
    + "))",
    f"ALTER TABLE {SCHEMA}.watchers ADD COLUMN params jsonb NOT NULL DEFAULT '{{}}'::jsonb",
    f"ALTER TABLE {SCHEMA}.watchers ADD CONSTRAINT watchers_params_object "
    "CHECK (jsonb_typeof(params) = 'object')",
    # The administration service writes it; the poll loop reads it. Neither needs more.
    f"GRANT UPDATE (params) ON {SCHEMA}.watchers TO oaf_app",
)

# 0006's A16 with the two changes the module docstring names. Every other line is 0006's.
#
# Dropped and created rather than replaced in place, as ``0010`` did for
# ``oaf.bound_trigger_target``: this repository's ``tests/test_migration_text.py`` holds every
# definer body to the one shape oaf-api's generator reads, and that shape is ``CREATE FUNCTION``.
# oaf-api's parser does accept ``CREATE OR REPLACE`` (``migration_text._DEFINITION``), so this is
# about keeping one spelling here rather than about what the guard can read. **The drop takes the
# grant with it**, so the firing login's EXECUTE is granted again below (module docstring) -- the
# shape oaf-api#566 had to learn by breaking an install.
ENQUEUE_POLLS = """CREATE FUNCTION oaf.enqueue_watcher_polls()
RETURNS TABLE (enqueued integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $enqueue_watcher_polls$
DECLARE
  w record;
BEGIN
  enqueued := 0;
  FOR w IN
    SELECT wa.tenant_id, wa.trigger_id, wa.interval_s, wa.connection_id,
           (t.kind = 'watcher' AND t.enabled AND NOT t.disabled_by_suspension
            AND l.state IS NOT DISTINCT FROM 'active') AS live
      FROM m11_triggers.watchers wa
      JOIN m11_triggers.triggers t ON t.tenant_id = wa.tenant_id AND t.id = wa.trigger_id
      LEFT JOIN oaf.tenant_links l ON l.tenant_id = wa.tenant_id
     WHERE wa.next_poll_at <= now()
       AND wa.status <> 'stopped'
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
    -- The connection is this module's own row's, not a caller's (P4S-30, oaf-api#566): the poll's
    -- credential is bound to it, and M5 answers get_watcher_connection for that one connection.
    PERFORM oaf.enqueue_firing_job_row(w.tenant_id, 'watcher_poll', w.trigger_id, NULL, NULL,
                                       w.connection_id);
    -- One poll in flight: past the job's lease, until the poll loop sets the next one.
    UPDATE m11_triggers.watchers wa
       SET next_poll_at = now() + interval '15 minutes' + make_interval(secs => w.interval_s)
     WHERE wa.tenant_id = w.tenant_id AND wa.trigger_id = w.trigger_id;
    enqueued := enqueued + 1;
  END LOOP;
  RETURN NEXT;
END
$enqueue_watcher_polls$"""

OWNED = (
    f"GRANT {DEFINER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {DEFINER}",
    f"SET ROLE {DEFINER}",
    f"DROP FUNCTION {ENQUEUE_SIG}",
    ENQUEUE_POLLS,
    # The drop above took 0007's grant with it, so it is made again -- to the trigger service's
    # own firing login, which is where 0007 moved it, and to nobody else. PUBLIC never had it.
    f"REVOKE EXECUTE ON FUNCTION {ENQUEUE_SIG} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {ENQUEUE_SIG} TO {WORKER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {DEFINER}",
    f"REVOKE {DEFINER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLE, *OWNED):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
