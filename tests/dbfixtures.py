# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Fixtures for the tests that need Postgres.

``OAF_TEST_DATABASE_URL`` names the superuser of a database prepared by ``scripts/db_setup.sh``
(bootstrapped and migrated by the pinned ``oaf-api`` image, then ``m11_triggers``), and
``OAF_TEST_SECRETS_DIR`` the directory bootstrap wrote the password files to. Without them these
tests skip, and under ``CI=true`` they fail -- a database suite that quietly skipped would report
green with nothing measured.

**One login per caller, because the privileges are the design.** ``oaf_worker`` for the webhook
handler's no-credential steps, ``oaf_app`` for administration and the test button,
``oaf_triggers_worker`` for the schedule loop and ``oaf_triggers_maintenance`` for the lifecycle
consumer's apply half (oaf-triggers#24), ``oaf_maint`` and ``oaf_files_maintenance`` for the purge.
The superuser plants rows and reads the answer; it never stands in for a caller.

**M9's ``run_committed`` (A101) is not written yet.** ``oaf.firing_outcome`` calls it by name. The
``run_committed`` fixture installs a stand-in with the pinned signature that answers from a
one-column table the test plants, so A100's and A80's own behaviour can be measured: revoke first,
then ask, then record. No test asserts anything about A101 itself. When oaf-orchestrator lands A101
the fixture finds it and refuses to shadow it (the test then needs a real committed run instead).
"""

import hashlib
import os
import secrets as secrets_module
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import psycopg
import pytest

DATABASE_URL = os.environ.get("OAF_TEST_DATABASE_URL")
SECRETS_DIR = os.environ.get("OAF_TEST_SECRETS_DIR")

SCHEMA = "m11_triggers"
DEFINER = SCHEMA + "_definer"
STANDIN_SCHEMA = "m09_orchestrator"

RUN_COMMITTED_STANDIN = f"""
CREATE FUNCTION {STANDIN_SCHEMA}.run_committed(p_run uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $run_committed$
  SELECT EXISTS (SELECT 1 FROM {STANDIN_SCHEMA}.standin_committed c WHERE c.run_id = p_run)
$run_committed$
"""


def require_database() -> tuple[str, Path]:
    if not DATABASE_URL or not SECRETS_DIR:
        message = "set OAF_TEST_DATABASE_URL and OAF_TEST_SECRETS_DIR (scripts/db_setup.sh)"
        if os.environ.get("CI") == "true":
            pytest.fail(message)
        pytest.skip(message)
    return DATABASE_URL, Path(SECRETS_DIR)


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def connect(login: str, *, autocommit: bool = False) -> psycopg.Connection:
    """A connection as one of bootstrap's logins, with the password file bootstrap wrote."""
    url, secrets_dir = require_database()
    password = (secrets_dir / f"{login}.password").read_text().strip()
    info = psycopg.conninfo.conninfo_to_dict(url)
    info.update(user=login, password=password)
    return psycopg.connect(psycopg.conninfo.make_conninfo(**info), autocommit=autocommit)


@contextmanager
def scoped(conn: psycopg.Connection, credential_hash: str, tenant: uuid.UUID) -> Iterator[str]:
    """One transaction scoped the way the kernel's ``scope_transaction`` scopes it: the hash and
    tenant first, then the credential's kind, read once (which is where M1 takes a bound firing
    credential ``FOR SHARE``). Yields the kind the database says it is."""
    with conn.transaction():
        conn.execute(
            "SELECT set_config('app.credential_hash', %s, true), "
            "set_config('app.tenant_id', %s, true)",
            (credential_hash, str(tenant)),
        )
        row = conn.execute("SELECT oaf.current_credential_kind()").fetchone()
        assert row is not None
        yield row[0]


@dataclass(frozen=True)
class Credential:
    value: str
    hash: str
    tenant: uuid.UUID
    kind: str


@dataclass(frozen=True)
class Planted:
    """One webhook trigger and its endpoint."""

    tenant: uuid.UUID
    trigger: uuid.UUID
    endpoint: uuid.UUID
    token: str
    header_key: str


@dataclass
class Rows:
    """Rows a test wrote as the superuser, removed when it ends."""

    su: psycopg.Connection
    hashes: list[str] = field(default_factory=list)
    tenants: list[uuid.UUID] = field(default_factory=list)

    def tenant(self, state: str = "active") -> uuid.UUID:
        found = uuid.uuid4()
        self.su.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, %s)", (found, state)
        )
        self.tenants.append(found)
        return found

    def credential(
        self, kind: str = "session", *, tenant: uuid.UUID, expires: str = "1 hour"
    ) -> Credential:
        value = secrets_module.token_hex(32)
        hashed = sha256(value)
        extra = ""
        if kind == "file_link":
            extra = ", file_id, method"
        self.su.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at"
            + extra
            + ") VALUES (%s, %s, %s, %s, now() + %s::interval"
            + (", gen_random_uuid(), 'GET'" if kind == "file_link" else "")
            + ")",
            (hashed, tenant, kind, uuid.uuid4(), expires),
        )
        self.hashes.append(hashed)
        return Credential(value, hashed, tenant, kind)

    def webhook(
        self,
        tenant: uuid.UUID,
        *,
        enabled: bool = True,
        suspended: bool = False,
        keyed: bool = True,
        max_starts_per_minute: int = 60,
        max_running: int = 10,
        endpoint: uuid.UUID | None = None,
        secret_id: str | None = None,
        response_mode: str = "at_once",
        timeout_s: int = 30,
    ) -> Planted:
        """A header-key webhook; with ``secret_id`` (an M3 handle) a signature one."""
        trigger = uuid.uuid4()
        endpoint = endpoint or uuid.uuid4()
        token = secrets_module.token_urlsafe(32)
        header_key = secrets_module.token_urlsafe(32)
        self.su.execute(
            f"INSERT INTO {SCHEMA}.triggers (tenant_id, id, kind, target_kind, target_id, "
            "target_version, enabled, disabled_by_suspension, max_running, "
            "max_starts_per_minute, created_by_kind, created_by_id) VALUES (%s, %s, 'webhook', "
            "'diagnostic', 'diagnostic', 1, %s, %s, %s, %s, 'user', 'usr_planted')",
            (tenant, trigger, enabled, suspended, max_running, max_starts_per_minute),
        )
        signed = secret_id is not None
        self.su.execute(
            f"INSERT INTO {SCHEMA}.webhook_endpoints (tenant_id, id, trigger_id, hook_token, "
            "auth_mode, header_key_hash, secret_id, response_mode, timeout_s) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                tenant,
                endpoint,
                trigger,
                token,
                "signature" if signed else "header_key",
                sha256(header_key) if keyed and not signed else None,
                secret_id,
                response_mode,
                timeout_s,
            ),
        )
        return Planted(tenant, trigger, endpoint, token, header_key)

    def firing_credentials(self, firing: uuid.UUID) -> list[tuple[str, bool, bool]]:
        """(hash, revoked, live) of every credential bound to one firing, oldest first."""
        found = self.su.execute(
            "SELECT hash, revoked, (NOT revoked AND expires_at > now()) FROM oaf.credentials "
            "WHERE kind = 'job' AND bound_source_kind = 'webhook_firing' "
            "AND bound_source_id = %s ORDER BY created_at, hash",
            (firing,),
        ).fetchall()
        return [(h, r, live) for h, r, live in found]

    def cleanup(self) -> None:
        if self.tenants:
            self.su.execute(
                "DELETE FROM oaf.credentials WHERE kind = 'job' AND tenant_id = ANY(%s)",
                (self.tenants,),
            )
            for table in (
                "trigger_firings",
                "watcher_seen",
                "watchers",
                "schedules",
                "webhook_endpoints",
                "outbox",
                "oaf_internal_idempotency",
                "triggers",
            ):
                self.su.execute(
                    f"DELETE FROM {SCHEMA}.{table} WHERE tenant_id = ANY(%s)", (self.tenants,)
                )
            self.su.execute(
                "DELETE FROM oaf.tenant_links WHERE tenant_id = ANY(%s)", (self.tenants,)
            )
        if self.hashes:
            self.su.execute("DELETE FROM oaf.credentials WHERE hash = ANY(%s)", (self.hashes,))


@pytest.fixture
def su() -> Iterator[psycopg.Connection]:
    url, _ = require_database()
    with psycopg.connect(url, autocommit=True) as connection:
        yield connection


@pytest.fixture
def rows(su: psycopg.Connection) -> Iterator[Rows]:
    found = Rows(su)
    try:
        yield found
    finally:
        found.cleanup()


@pytest.fixture
def worker() -> Iterator[psycopg.Connection]:
    """``oaf_worker``: the webhook handler's login."""
    with connect("oaf_worker", autocommit=True) as connection:
        yield connection


@pytest.fixture
def firing() -> Iterator[psycopg.Connection]:
    """``oaf_triggers_worker``: the schedule loop's login (oaf-triggers#24)."""
    with connect("oaf_triggers_worker", autocommit=True) as connection:
        yield connection


@pytest.fixture
def app() -> Iterator[psycopg.Connection]:
    """``oaf_app``: the listeners' and the administration service's login."""
    with connect("oaf_app", autocommit=True) as connection:
        yield connection


@pytest.fixture(scope="session")
def run_committed() -> Iterator[str]:
    """Make sure M9's A101 can be called; plant committed runs with ``commit_run``."""
    url, _ = require_database()
    with psycopg.connect(url, autocommit=True) as connection:
        found = connection.execute(
            "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = %s AND p.proname = 'run_committed'",
            (STANDIN_SCHEMA,),
        ).fetchone()
        assert found is not None
        if found[0]:
            pytest.fail("M9's run_committed exists here: plant real committed runs instead")
        had_schema = connection.execute(
            "SELECT count(*) FROM pg_namespace WHERE nspname = %s", (STANDIN_SCHEMA,)
        ).fetchone()
        assert had_schema is not None
        if not had_schema[0]:
            connection.execute(f"CREATE SCHEMA {STANDIN_SCHEMA}")
        connection.execute(f"CREATE TABLE {STANDIN_SCHEMA}.standin_committed (run_id uuid)")
        connection.execute(RUN_COMMITTED_STANDIN)
        connection.execute(f"GRANT USAGE ON SCHEMA {STANDIN_SCHEMA} TO {DEFINER}")
        connection.execute(
            f"GRANT EXECUTE ON FUNCTION {STANDIN_SCHEMA}.run_committed(uuid) TO {DEFINER}"
        )
        try:
            yield "stand-in"
        finally:
            connection.execute(f"DROP FUNCTION {STANDIN_SCHEMA}.run_committed(uuid)")
            connection.execute(f"DROP TABLE {STANDIN_SCHEMA}.standin_committed")
            if not had_schema[0]:
                connection.execute(f"DROP SCHEMA {STANDIN_SCHEMA}")
            else:
                connection.execute(f"REVOKE USAGE ON SCHEMA {STANDIN_SCHEMA} FROM {DEFINER}")


def commit_run(su: psycopg.Connection, run_id: uuid.UUID) -> None:
    """Make the stand-in A101 say this run committed."""
    su.execute(f"INSERT INTO {STANDIN_SCHEMA}.standin_committed (run_id) VALUES (%s)", (run_id,))
