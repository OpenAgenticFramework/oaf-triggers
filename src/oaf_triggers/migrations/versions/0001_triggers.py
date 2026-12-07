# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11 lands at phase 2: the trigger tables, their walls and their grants (contract M11 section 1).

This is the revision ``oaf-api``'s guard names as ``m11_triggers``' phase 2 landing
(``PHASE_HEADS``, rules.md 15). Before it every phase 2 pin of this module is refused if present;
after it each is owed once the revision its pin names has run. The definers are ``0002``'s.

**Seven tenant tables** (section 1, less phase 4's ``email_addresses`` and the installation-scope
``inbound_email_settings``, which their own task brings):

* ``triggers`` -- one row per trigger: kind, target and its pinned version, the per-trigger limits,
  ``enabled`` and ``disabled_by_suspension`` (on only while a suspension turned the trigger off,
  so a reactivation re-enables exactly those and a restore none), and the readable part of its
  spec. Never a secret and never a secret's hash.
* ``webhook_endpoints`` -- the URL's random path token, the auth mode, and **either** the header
  key's sha256 **or** the signing secret's M3 handle (``sec_…``), never a value (R24, rule 5).
* ``schedules`` -- cron or plain interval, the time zone (required, never empty), the missed-run
  policy, the next fire time and the last fired slot.
* ``watchers`` and ``watcher_seen`` -- the sample watcher's source, interval, status and failure
  count, and the item keys it has already started a run for.
* ``trigger_firings`` -- one row per firing. Its id is a **random** uuid (``gen_random_uuid()``,
  version 4): it is the only key ``oaf.firing_outcome`` takes, so it must not be guessable (fix
  round 5). The run id is pre-allocated here, before the run exists, and is unique. ``bound_txid``
  is the transaction that inserted or last reopened the row, which is what
  ``oaf.firing_binding`` answers ``this_transaction`` from; ``reopened_txid`` is kept as the
  contract names it, set only by a reopen.
* ``outbox`` -- this module's events (R10), commit-safe as M18's: ``xact`` is stamped by a trigger
  and ``read_outbox`` (0002) returns whole finished transactions only.

**The walls** (section 1's job admission, ruling of 2026-10-29, and oaf-api#404's ``file_link``
refusal, written in from creation so no release ever had a wall that admitted a link):

* ``webhook_endpoints`` and ``schedules`` are read and written only by the administration service
  and the definers, **never by a job**: their wall refuses ``job`` as well as ``file_link``.
* ``triggers`` is read by a job (a firing job reads its trigger) and written by none: the
  ``FOR ALL`` wall refuses ``job`` and a ``FOR SELECT`` policy, ``tenant_read``, admits it to read.
* ``trigger_firings``, ``watchers``, ``watcher_seen`` and ``outbox`` admit the job: the plain
  tenant wall, less ``file_link``.
* The kernel's idempotency table (ADR 0020 point 6) is created by the kernel's statements and its
  wall moved onto the same refusal in this revision, as oaf-orchestrator's 0003g moved M9's.

Every tenant table is ``ENABLE`` + ``FORCE`` row-level security with exactly those policies.

**Why the definer owner must bypass the wall**, which the paired ``oaf-api`` change pins.
``oaf.resolve_webhook_endpoint`` finds an endpoint by its token, ``oaf.enqueue_webhook_firing``
counts and inserts a firing, and ``oaf.firing_outcome`` revokes and records, all with **no tenant
credential** (no credential exists yet, or the handler must not borrow one): under ``FORCE`` a
non-bypassing owner would see no row and answer "unknown" for every hook -- a check whose failure
mode is silence. Its grants bound it instead: the four tables below and nothing else of this
schema, plus ``SELECT (tenant_id, state)`` on ``oaf.tenant_links``, which oaf-api's M2 chain grants.

This file names only ``m11_triggers`` and ``oaf``; role names that would read as foreign schema
names to the database-access lint are built from the schema name.
"""

from alembic import op
from oaf_kernel.internal.idempotency import idempotency_tables_sql

revision = "0001_triggers"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"

# Built, not written: see the module docstring.
DEFINER = SCHEMA + "_definer"
READER = SCHEMA + "_outbox_reader"
PURGE = "oaf_purge"

TENANT = "tenant_id = (SELECT oaf.current_tenant())"
NO_FILE_LINK = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
NO_JOB = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job'"
#: The plain tenant wall less a ``file_link`` (oaf-api#404): every full-scope kind and ``job``.
TENANT_WALL_NO_LINK = f"{TENANT} AND {NO_FILE_LINK}"
#: The tables no job reaches: the plain wall less a ``job`` and a ``file_link``.
TENANT_WALL_NO_JOB = f"{TENANT} AND {NO_JOB} AND {NO_FILE_LINK}"

#: Contract section 4's events, exactly. The outbox refuses any other type.
EVENT_TYPES = ", ".join(
    f"'{t}'"
    for t in (
        "trigger.trigger.created",
        "trigger.trigger.updated",
        "trigger.trigger.deleted",
        "trigger.trigger.enabled",
        "trigger.trigger.disabled",
        "trigger.trigger.fired",
        "trigger.trigger.limited",
        "trigger.schedule.missed",
        "trigger.watcher.failing",
        "trigger.watcher.stopped",
        "trigger.secret.rotated",
    )
)

TABLES: tuple[str, ...] = (
    # The migrate step has already created this module's schema (ADR 0010 point 3).
    f"""
    CREATE TABLE {SCHEMA}.triggers (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL UNIQUE,
        kind text NOT NULL CHECK (kind IN ('webhook', 'schedule', 'watcher', 'email')),
        target_kind text NOT NULL CHECK (target_kind IN ('agent', 'workflow', 'diagnostic')),
        target_id text NOT NULL CHECK (target_id <> ''),
        target_version integer NOT NULL CHECK (target_version >= 1),
        -- P2-G2: the diagnostic target is M09's built-in definition, id "diagnostic", version 1.
        CHECK (target_kind <> 'diagnostic'
               OR (target_id = 'diagnostic' AND target_version = 1)),
        source_node_id text,
        enabled boolean NOT NULL DEFAULT true,
        -- On only while a suspension turned the trigger off (contract section 4).
        disabled_by_suspension boolean NOT NULL DEFAULT false,
        CHECK (NOT (enabled AND disabled_by_suspension)),
        -- P2-G12: defaults 10 and 60, ranges 1-1,000 and 1-6,000.
        max_running integer NOT NULL DEFAULT 10 CHECK (max_running BETWEEN 1 AND 1000),
        max_starts_per_minute integer NOT NULL DEFAULT 60
            CHECK (max_starts_per_minute BETWEEN 1 AND 6000),
        -- The readable spec (``Trigger.spec_view``). Never a secret.
        spec jsonb NOT NULL DEFAULT '{{}}'::jsonb,
        created_by_kind text NOT NULL,
        created_by_id text NOT NULL,
        installation_id uuid,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, id)
    )
    """,
    f"CREATE INDEX triggers_by_target ON {SCHEMA}.triggers "
    "(tenant_id, target_kind, target_id, created_at DESC, id DESC)",
    f"CREATE INDEX triggers_newest ON {SCHEMA}.triggers (tenant_id, created_at DESC, id DESC)",
    f"""
    CREATE TABLE {SCHEMA}.webhook_endpoints (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL UNIQUE,
        trigger_id uuid NOT NULL,
        -- The URL's random path token: 256 bits, URL-safe base64 without padding.
        hook_token text NOT NULL UNIQUE CHECK (hook_token ~ '^[A-Za-z0-9_-]{{43,}}$'),
        auth_mode text NOT NULL CHECK (auth_mode IN ('signature', 'header_key')),
        -- A header key's sha256, never the key; a signing secret's M3 handle, never the value.
        header_key_hash text CHECK (header_key_hash ~ '^[0-9a-f]{{64}}$'),
        secret_id text CHECK (secret_id ~ '^sec_[0-9a-f]{{32}}$'),
        CHECK (auth_mode = 'signature' OR secret_id IS NULL),
        CHECK (auth_mode = 'header_key' OR header_key_hash IS NULL),
        response_mode text NOT NULL DEFAULT 'at_once'
            CHECK (response_mode IN ('at_once', 'with_result')),
        timeout_s integer NOT NULL DEFAULT 30 CHECK (timeout_s BETWEEN 1 AND 120),
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, id),
        UNIQUE (tenant_id, trigger_id),
        FOREIGN KEY (tenant_id, trigger_id) REFERENCES {SCHEMA}.triggers (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.schedules (
        tenant_id uuid NOT NULL,
        trigger_id uuid NOT NULL,
        cron text,
        every_minutes integer CHECK (every_minutes BETWEEN 1 AND 10080),
        daily_at text CHECK (daily_at ~ '^[0-2][0-9]:[0-5][0-9]$'),
        CHECK (num_nonnulls(cron, every_minutes, daily_at) = 1),
        -- Always a time zone (rule 7); the service validates the name.
        time_zone text NOT NULL CHECK (time_zone <> ''),
        missed text NOT NULL DEFAULT 'run_once' CHECK (missed IN ('run_once', 'skip')),
        next_fire_at timestamptz NOT NULL,
        last_fired_slot timestamptz,
        PRIMARY KEY (tenant_id, trigger_id),
        FOREIGN KEY (tenant_id, trigger_id) REFERENCES {SCHEMA}.triggers (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    f"CREATE INDEX schedules_due ON {SCHEMA}.schedules (next_fire_at)",
    f"""
    CREATE TABLE {SCHEMA}.watchers (
        tenant_id uuid NOT NULL,
        trigger_id uuid NOT NULL,
        source text NOT NULL CHECK (source IN ('rss', 'http_poll')),
        url text,
        connection_id text,
        CHECK (num_nonnulls(url, connection_id) = 1),
        interval_s integer NOT NULL CHECK (interval_s >= 60),
        push_subscription jsonb,
        status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'failing', 'stopped')),
        failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
        next_poll_at timestamptz NOT NULL DEFAULT now(),
        last_poll_at timestamptz,
        last_error text,
        PRIMARY KEY (tenant_id, trigger_id),
        FOREIGN KEY (tenant_id, trigger_id) REFERENCES {SCHEMA}.triggers (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    f"CREATE INDEX watchers_due ON {SCHEMA}.watchers (next_poll_at) WHERE status <> 'stopped'",
    f"""
    CREATE TABLE {SCHEMA}.watcher_seen (
        tenant_id uuid NOT NULL,
        trigger_id uuid NOT NULL,
        -- A hash of the item's identity, never the item.
        item_key text NOT NULL CHECK (item_key <> ''),
        first_seen_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, trigger_id, item_key),
        FOREIGN KEY (tenant_id, trigger_id) REFERENCES {SCHEMA}.triggers (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.trigger_firings (
        tenant_id uuid NOT NULL,
        -- Random (version 4), never caller input: it is oaf.firing_outcome's only key.
        id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        trigger_id uuid NOT NULL,
        -- Where the firing came from. Each source is its own key space, so a sender's delivery key
        -- can never name a test-button firing, a schedule slot or a watcher item.
        source text NOT NULL CHECK (source IN ('delivery', 'test', 'schedule', 'watcher', 'email')),
        firing_key text NOT NULL CHECK (firing_key <> '' AND length(firing_key) <= 256),
        run_id uuid NOT NULL UNIQUE,
        -- The run's input (contract M11 section 1: "input payload (until the job has started the
        -- run; then cleared)"). Cleared when the run starts and when a firing is abandoned or
        -- limited; a keyed retry brings it again. Gone with the tenant's purge.
        payload jsonb,
        outcome text NOT NULL DEFAULT 'pending'
            CHECK (outcome IN ('pending', 'started', 'limited', 'refused', 'abandoned')),
        limit_hit text CHECK (limit_hit IN ('max_running', 'max_starts_per_minute')),
        CHECK ((outcome = 'limited') = (limit_hit IS NOT NULL)),
        -- The transaction that inserted or last reopened the row (oaf.firing_binding).
        bound_txid xid8 NOT NULL DEFAULT pg_current_xact_id(),
        reopened_txid xid8,
        -- The current bound credential's expiry, copied at mint (fix round 5).
        credential_expires_at timestamptz,
        -- A with-result webhook's response.
        response jsonb,
        -- A schedule firing's slot; the firing key in instant form.
        slot timestamptz,
        -- When it was last admitted to start (inserted or reopened); the index's way in.
        fired_at timestamptz NOT NULL DEFAULT now(),
        -- Every admission of this firing in the last minute, the insert and each reopen: what
        -- max_starts_per_minute counts, so a firing started, abandoned and retried under one key
        -- spends a slot each time. Empty on a row the limit itself turned away.
        admissions timestamptz[] NOT NULL DEFAULT ARRAY[now()],
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, id),
        UNIQUE (tenant_id, trigger_id, source, firing_key),
        FOREIGN KEY (tenant_id, trigger_id) REFERENCES {SCHEMA}.triggers (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    # The per-minute count reads one trigger's recent firings.
    f"CREATE INDEX trigger_firings_recent ON {SCHEMA}.trigger_firings (trigger_id, fired_at)",
    # listTriggerFirings: one trigger's history, newest first.
    f"CREATE INDEX trigger_firings_newest ON {SCHEMA}.trigger_firings "
    "(tenant_id, trigger_id, created_at DESC, id DESC)",
    f"""
    CREATE TABLE {SCHEMA}.outbox (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        trigger_id uuid NOT NULL,
        type text NOT NULL CHECK (type IN ({EVENT_TYPES})),
        payload jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        xact xid8 NOT NULL DEFAULT pg_current_xact_id()
    )
    """,
    f"CREATE INDEX outbox_xact_seq_idx ON {SCHEMA}.outbox (xact, seq)",
)

# As M2's 0020 and M18's 0003: the inserting transaction's id whatever the writer supplied, never
# changed after. Not a definer: it runs as the writer.
STAMP: tuple[str, ...] = (
    """CREATE FUNCTION m11_triggers.outbox_stamp_xact() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $outbox_stamp_xact$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.xact IS DISTINCT FROM OLD.xact THEN
      RAISE EXCEPTION 'outbox: xact cannot change' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  NEW.xact := pg_current_xact_id();
  RETURN NEW;
END
$outbox_stamp_xact$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.outbox_stamp_xact() FROM PUBLIC",
    f"CREATE TRIGGER outbox_stamp_xact BEFORE INSERT OR UPDATE OF xact ON {SCHEMA}.outbox "
    f"FOR EACH ROW EXECUTE FUNCTION {SCHEMA}.outbox_stamp_xact()",
)

#: Every tenant table, with its ``FOR ALL`` wall.
WALLED: tuple[tuple[str, str], ...] = (
    ("triggers", TENANT_WALL_NO_JOB),
    ("webhook_endpoints", TENANT_WALL_NO_JOB),
    ("schedules", TENANT_WALL_NO_JOB),
    ("watchers", TENANT_WALL_NO_LINK),
    ("watcher_seen", TENANT_WALL_NO_LINK),
    ("trigger_firings", TENANT_WALL_NO_LINK),
    ("outbox", TENANT_WALL_NO_LINK),
)


def _walls() -> list[str]:
    out: list[str] = []
    for table, wall in WALLED:
        out += [
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} USING ({wall}) WITH CHECK ({wall})",
        ]
    # A job reads its trigger and writes none (section 1).
    out.append(
        f"CREATE POLICY tenant_read ON {SCHEMA}.triggers FOR SELECT USING ({TENANT_WALL_NO_LINK})"
    )
    return out


#: The kernel's idempotency wall, moved onto the file_link refusal as soon as it exists.
IDEMPOTENCY_WALL = (
    f"ALTER POLICY oaf_internal_idempotency_tenant ON {SCHEMA}.oaf_internal_idempotency "
    f"USING ({TENANT_WALL_NO_LINK}) WITH CHECK ({TENANT_WALL_NO_LINK})"
)

ALL_TABLES = ", ".join(f"{SCHEMA}.{table}" for table, _ in WALLED)

GRANTS: tuple[str, ...] = (
    f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC",
    f"REVOKE ALL ON {ALL_TABLES} FROM PUBLIC",
    # The two logins this module runs as: the listeners and the administration service
    # (oaf_app), and the webhook handler's no-credential steps and the firing jobs (oaf_worker).
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app, oaf_worker",
    # Administration: the trigger and its spec rows, behind the walls.
    f"GRANT SELECT, INSERT, UPDATE, DELETE ON {SCHEMA}.triggers, {SCHEMA}.webhook_endpoints, "
    f"{SCHEMA}.schedules, {SCHEMA}.watchers TO oaf_app",
    # The firing history (listTriggerFirings) is read, never written, by administration.
    f"GRANT SELECT ON {SCHEMA}.trigger_firings TO oaf_app",
    f"GRANT INSERT (tenant_id, trigger_id, type, payload) ON {SCHEMA}.outbox TO oaf_app",
    # A firing job under its job credential: reads its trigger, records the outcome on its
    # firing row and clears the payload, polls and marks seen, writes its events. It never
    # inserts a firing (only the definers do) and never deletes one.
    f"GRANT SELECT ON {SCHEMA}.triggers TO oaf_worker",
    f"GRANT SELECT, UPDATE (outcome, limit_hit, payload, response, updated_at) "
    f"ON {SCHEMA}.trigger_firings TO oaf_worker",
    f"GRANT SELECT, UPDATE (status, failures, next_poll_at, last_poll_at, last_error) "
    f"ON {SCHEMA}.watchers TO oaf_worker",
    f"GRANT SELECT, INSERT ON {SCHEMA}.watcher_seen TO oaf_worker",
    f"GRANT INSERT (tenant_id, trigger_id, type, payload) ON {SCHEMA}.outbox TO oaf_worker",
    # A76's owner: this one outbox, and nothing else (R38: no login reads an outbox table).
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {READER}",
    f"GRANT SELECT ON {SCHEMA}.outbox TO {READER}",
    # The purge owner, for purge_tenant_rows alone.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {PURGE}",
    f"GRANT SELECT, DELETE ON {ALL_TABLES} TO {PURGE}",
)

# The definer owner's grants: what A79, A80, A14, A97 and A100 read and write, and nothing else.
# That, and not the tenant wall, is what bounds them (see the module docstring). ``UPDATE`` on
# ``triggers`` is the one column a ``FOR UPDATE`` lock needs and is never written.
DEFINER_GRANTS: tuple[str, ...] = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {DEFINER}",
    f"GRANT SELECT, UPDATE (updated_at) ON {SCHEMA}.triggers TO {DEFINER}",
    f"GRANT SELECT ON {SCHEMA}.webhook_endpoints TO {DEFINER}",
    f"GRANT SELECT, INSERT, UPDATE ON {SCHEMA}.trigger_firings TO {DEFINER}",
    f"GRANT INSERT (tenant_id, trigger_id, type, payload) ON {SCHEMA}.outbox TO {DEFINER}",
)


def upgrade() -> None:
    for statement in (
        *TABLES,
        *STAMP,
        *_walls(),
        *GRANTS,
        *DEFINER_GRANTS,
        *idempotency_tables_sql(SCHEMA, "oaf_app"),
        IDEMPOTENCY_WALL,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
