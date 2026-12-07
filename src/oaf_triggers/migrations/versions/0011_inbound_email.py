# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Inbound email: the addresses, the mail domain and the intake definers (oaf-triggers#6).

Contract M11 section 1 ``email_addresses`` and ``inbound_email_settings``, section 2 *Inbound
email* (P4S-29), and the intake row of the firing sequences.

**``email_addresses``** -- one row per email trigger: its random local part (20 lowercase base32
characters, unique across the installation, since the address names no tenant) and its optional
sender allowlist (lowercased addresses; ``NULL`` admits any sender). A tenant table: ENABLE +
FORCE row-level security with the one wall, the plain tenant wall less a ``file_link``, because the
intake job reads the allowlist under its ``job`` credential (section 1's job admission). Written by
the administration service (``oaf_app``); read by the intake job (``oaf_triggers_worker``) and by
the two definers below.

**``inbound_email_settings``** -- installation scope, no tenant column: one row (a ``CHECK``
admits no second), seeded with no domain, so inbound email is **off** until the operator sets one.
**Only an operator writes it, decided in the database**: ``inbound_email_operator_only()`` is a
trigger function (not a definer) before every ``INSERT`` and ``UPDATE`` that raises ``42501``
unless the credential in scope is a live operator session, as M01's A46
``oaf.current_credential_is_operator()`` answers, the shape oaf-orchestrator's ``0003l`` gives the
run caps. ``oaf_app`` reads it (a trigger's address) and updates the domain; the SMTP listener
(``oaf_triggers_worker``) reads it to know which domain it receives for. No login deletes it.

**``oaf.resolve_email_address(text, text)``** -- the listener's ``RCPT TO`` step, with no
credential. It answers one word and never a tenant or a trigger: ``off`` (no mail domain),
``unknown`` (no live email trigger has that local part: unknown, turned off, turned off by a
suspension, or its tenant not ``active``, all alike), ``sender_not_allowed`` (the address has an
allowlist that does not name the envelope sender), or ``accept``.

**A17 ``oaf.enqueue_email_intake(text, text, text, bytea)``** -- the listener's ``DATA`` step, with
no credential, keyed on the address row its local part finds (ruling R6). The same refusals as the
resolve step (except the sender, which the job checks against the list as it then stands), then,
holding the trigger row ``FOR UPDATE`` so the per-minute count is taken one message at a time:

* a firing key that already has a row on this trigger answers ``duplicate`` and writes nothing: a
  re-delivered message starts no second run;
* over ``max_starts_per_minute`` (every admission in the last minute, as A80 and A81 count) it
  answers ``limited`` and writes nothing, so the listener answers a temporary failure and the
  sending server retries the same message later;
* otherwise one ``trigger_firings`` row (``source = 'email'``, the firing key, a pre-allocated run
  id, and as its payload the raw message in base64 with the envelope sender and recipient, until
  the job has started the run) and one firing job through M1's A169
  ``oaf.enqueue_firing_job_row`` with kind ``email_firing`` and the key M9 sees,
  ``email:<firing key>``. ``oaf.dequeue_firing_job('email_firing')`` then hands that job a ``job``
  credential bound to it, which is what M18's intake ``store_file`` and M9's
  ``start_triggered_run`` accept. It answers ``queued``.

**Ruling: the definer takes the message.** The contract writes A17 as ``(text)``, the local part,
and says the listener "hands the message to that job". The listener holds no credential, so the
only way it can hand anything to a job is through the definer that creates the job; and A169
needs the firing key when the job is written, which only the message gives. So A17 takes the
envelope sender, the firing key and the message beside the local part, and stores the message on
the firing row the job is keyed to. The name and the keying (the address row) are the contract's.

**Grants.** ``oaf_triggers_worker`` executes both definers, reads the settings, reads the
addresses under a job credential, and may now write a firing's ``response`` (the job records why
a message was dropped there). The definer owner reads both tables. The purge owner may read and
delete addresses; a tenant purge deletes them with their triggers.

This file names only ``m11_triggers`` and ``oaf``; role names that would read as foreign schema
names to the database-access lint are built from the schema name.
"""

from alembic import op

revision = "0011_inbound_email"
down_revision = "0010_bound_trigger_source_node"
branch_labels = None
depends_on = None

SCHEMA = "m11_triggers"
# Built, not written: see 0001's docstring.
DEFINER = SCHEMA + "_definer"
PURGE = "oaf_purge"
WORKER = "oaf_triggers_worker"

TENANT = "tenant_id = (SELECT oaf.current_tenant())"
NO_FILE_LINK = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
#: 0001's plain tenant wall less a ``file_link``: the intake job reads the allowlist.
TENANT_WALL_NO_LINK = f"{TENANT} AND {NO_FILE_LINK}"

#: Contract M11 section 2 (P4S-29): 20 lowercase base32 characters.
LOCAL_PART = "^[a-z2-7]{20}$"
#: A mail domain: lowercase DNS labels, at least two, the whole at most 240 characters so that
#: ``in.<domain>`` stays within a host name's 253.
MAIL_DOMAIN = r"^(?=.{4,240}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$"
#: The longest firing key the listener writes (A169 takes 300 with the ``email:`` prefix).
MAX_KEY = 250
#: Contract M11 section 2: a message over 25 MiB is refused at DATA.
MAX_MESSAGE_BYTES = 25 * 1024 * 1024

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.email_addresses (
        tenant_id uuid NOT NULL,
        trigger_id uuid NOT NULL,
        local_part text NOT NULL UNIQUE CHECK (local_part ~ '{LOCAL_PART}'),
        -- NULL admits any sender; otherwise lowercased addresses, at most 100.
        sender_allowlist text[]
            CHECK (sender_allowlist IS NULL OR (cardinality(sender_allowlist) BETWEEN 1 AND 100
                   AND array_position(sender_allowlist, NULL) IS NULL)),
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, trigger_id),
        FOREIGN KEY (tenant_id, trigger_id) REFERENCES {SCHEMA}.triggers (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.inbound_email_settings (
        only_row boolean NOT NULL PRIMARY KEY DEFAULT true CHECK (only_row),
        mail_domain text CHECK (mail_domain IS NULL OR mail_domain ~ '{MAIL_DOMAIN}'),
        updated_at timestamptz NOT NULL DEFAULT now()
    )
    """,
)

# Not a definer: it runs as the login that writes and asks M01's A46 about the credential that
# login's transaction is scoped to (oaf-orchestrator 0003l's shape).
OPERATOR_ONLY = """CREATE FUNCTION m11_triggers.inbound_email_operator_only()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $inbound_email_operator_only$
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'inbound email: an operator session is required' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$inbound_email_operator_only$"""

TRIGGERS: tuple[str, ...] = (
    OPERATOR_ONLY,
    f"REVOKE ALL ON FUNCTION {SCHEMA}.inbound_email_operator_only() FROM PUBLIC",
    f"CREATE TRIGGER inbound_email_settings_operator_only BEFORE INSERT OR UPDATE "
    f"ON {SCHEMA}.inbound_email_settings FOR EACH ROW "
    f"EXECUTE FUNCTION {SCHEMA}.inbound_email_operator_only()",
)

# Seeded by the migrate login before the trigger exists: off until the operator sets a domain.
SEED = f"INSERT INTO {SCHEMA}.inbound_email_settings (only_row) VALUES (true)"

WALLS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.email_addresses ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SCHEMA}.email_addresses FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.email_addresses "
    f"USING ({TENANT_WALL_NO_LINK}) WITH CHECK ({TENANT_WALL_NO_LINK})",
)

# The RCPT step: one word, never a tenant or a trigger.
RESOLVE = """CREATE FUNCTION oaf.resolve_email_address(p_local_part text, p_sender text)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $resolve_email_address$
DECLARE
  domain text;
  addr record;
BEGIN
  SELECT s.mail_domain INTO domain FROM m11_triggers.inbound_email_settings s;
  IF domain IS NULL THEN
    RETURN 'off';
  END IF;
  IF p_local_part IS NULL OR p_local_part !~ '^[a-z2-7]{20}$' THEN
    RETURN 'unknown';
  END IF;
  SELECT a.sender_allowlist INTO addr
    FROM m11_triggers.email_addresses a
    JOIN m11_triggers.triggers t ON t.tenant_id = a.tenant_id AND t.id = a.trigger_id
    JOIN oaf.tenant_links l ON l.tenant_id = a.tenant_id
   WHERE a.local_part = p_local_part
     AND t.kind = 'email'
     AND t.enabled
     AND NOT t.disabled_by_suspension
     AND l.state = 'active';
  IF NOT FOUND THEN
    RETURN 'unknown';
  END IF;
  IF addr.sender_allowlist IS NOT NULL
     AND (p_sender IS NULL OR NOT (lower(p_sender) = ANY (addr.sender_allowlist))) THEN
    RETURN 'sender_not_allowed';
  END IF;
  RETURN 'accept';
END
$resolve_email_address$"""

# A17: keyed on the address row; the message is stored on the firing the job is keyed to. Written
# as a plain literal (the guard's reader takes no f-string): 250 is ``MAX_KEY`` and 26214400 is
# ``MAX_MESSAGE_BYTES``, which tests/test_migration_text.py ties to the kernel.
ENQUEUE = """CREATE FUNCTION oaf.enqueue_email_intake(p_local_part text, p_sender text,
    p_firing_key text, p_message bytea)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $enqueue_email_intake$
DECLARE
  domain text;
  trig record;
  counted integer;
  new_run uuid;
BEGIN
  IF p_firing_key IS NULL OR p_firing_key = '' OR length(p_firing_key) > 250
     OR p_message IS NULL OR octet_length(p_message) > 26214400
     OR p_sender IS NULL OR length(p_sender) > 320 THEN
    RAISE EXCEPTION 'enqueue_email_intake: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT s.mail_domain INTO domain FROM m11_triggers.inbound_email_settings s;
  IF domain IS NULL THEN
    RETURN 'off';
  END IF;
  IF p_local_part IS NULL OR p_local_part !~ '^[a-z2-7]{20}$' THEN
    RETURN 'unknown';
  END IF;
  -- The live email trigger the address row names, locked: one message is counted at a time.
  SELECT t.tenant_id, t.id, t.max_starts_per_minute INTO trig
    FROM m11_triggers.email_addresses a
    JOIN m11_triggers.triggers t ON t.tenant_id = a.tenant_id AND t.id = a.trigger_id
    JOIN oaf.tenant_links l ON l.tenant_id = a.tenant_id
   WHERE a.local_part = p_local_part
     AND t.kind = 'email'
     AND t.enabled
     AND NOT t.disabled_by_suspension
     AND l.state = 'active'
     FOR UPDATE OF t;
  IF NOT FOUND THEN
    RETURN 'unknown';
  END IF;
  -- The same message again: its firing exists, so it starts nothing new.
  IF EXISTS (SELECT 1 FROM m11_triggers.trigger_firings f
              WHERE f.tenant_id = trig.tenant_id AND f.trigger_id = trig.id
                AND f.source = 'email' AND f.firing_key = p_firing_key) THEN
    RETURN 'duplicate';
  END IF;
  -- Every admission in the last minute, as A80 counts a webhook's.
  SELECT count(a.at) INTO counted
    FROM m11_triggers.trigger_firings f
   CROSS JOIN LATERAL unnest(f.admissions) AS a(at)
   WHERE f.trigger_id = trig.id
     AND f.fired_at > now() - interval '1 minute'
     AND a.at > now() - interval '1 minute';
  IF counted >= trig.max_starts_per_minute THEN
    RETURN 'limited';
  END IF;
  new_run := (lpad(to_hex(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint), 12, '0')
              || '7' || substr(replace(gen_random_uuid()::text, '-', ''), 14, 19))::uuid;
  INSERT INTO m11_triggers.trigger_firings (tenant_id, trigger_id, source, firing_key, run_id,
                                            payload)
  VALUES (trig.tenant_id, trig.id, 'email', p_firing_key, new_run,
          jsonb_build_object('message', encode(p_message, 'base64'),
                             'sender', p_sender,
                             'to', p_local_part || '@in.' || domain));
  PERFORM oaf.enqueue_firing_job_row(trig.tenant_id, 'email_firing', trig.id,
                                     'email:' || p_firing_key, NULL);
  RETURN 'queued';
END
$enqueue_email_intake$"""

RESOLVE_SIG = "oaf.resolve_email_address(text, text)"
ENQUEUE_SIG = "oaf.enqueue_email_intake(text, text, text, bytea)"

GRANTS: tuple[str, ...] = (
    f"REVOKE ALL ON {SCHEMA}.email_addresses, {SCHEMA}.inbound_email_settings FROM PUBLIC",
    # Administration: an email trigger's address row, behind the wall; the domain, read for a
    # trigger's address and written by the operator (the trigger function decides who).
    f"GRANT SELECT, INSERT, UPDATE, DELETE ON {SCHEMA}.email_addresses TO oaf_app",
    f"GRANT SELECT, UPDATE (mail_domain, updated_at) ON {SCHEMA}.inbound_email_settings TO oaf_app",
    # The listener reads the domain; the intake job reads the allowlist under its credential and
    # records why a message was dropped on its firing.
    f"GRANT SELECT ON {SCHEMA}.inbound_email_settings TO {WORKER}",
    f"GRANT SELECT ON {SCHEMA}.email_addresses TO {WORKER}",
    f"GRANT UPDATE (response) ON {SCHEMA}.trigger_firings TO {WORKER}",
    # The two definers read both tables.
    f"GRANT SELECT ON {SCHEMA}.email_addresses, {SCHEMA}.inbound_email_settings TO {DEFINER}",
    # The purge owner, as for every tenant table.
    f"GRANT SELECT, DELETE ON {SCHEMA}.email_addresses TO {PURGE}",
)

# Each definer is created by its owner and granted by it (0002's momentary grant, oaf-api#21).
OWNED: tuple[str, ...] = (
    f"GRANT {DEFINER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {DEFINER}",
    f"SET ROLE {DEFINER}",
    RESOLVE,
    ENQUEUE,
    f"REVOKE EXECUTE ON FUNCTION {RESOLVE_SIG} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {ENQUEUE_SIG} FROM PUBLIC",
    # The SMTP listener runs as the trigger service's firing login.
    f"GRANT EXECUTE ON FUNCTION {RESOLVE_SIG}, {ENQUEUE_SIG} TO {WORKER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {DEFINER}",
    f"REVOKE {DEFINER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, SEED, *TRIGGERS, *WALLS, *GRANTS, *OWNED):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
