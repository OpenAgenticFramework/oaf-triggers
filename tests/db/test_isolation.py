# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Tenant isolation for M11, swept whole (oaf-api#38's trigger cases; ADR 0014).

Two tenants, each holding a row in every ``m11_triggers`` table, a second webhook trigger, and a
real firing minted by A80 with its bound ``job`` credential. Each tenant's credentials of every
kind -- ``session``, ``api_key``, ``run``, ``job``, ``file_link`` and the firing's own bound
``job`` credential -- are then turned on the other tenant:

* **In the database**, as the logins that hold the grants (``oaf_app`` and ``oaf_worker``): no
  read, update, delete or insert reaches the other tenant's rows, in any table, and a credential
  that claims the other tenant's id is no credential at all. Beside each refusal a control shows
  the same credential reading its own tenant's rows, so a zero is the wall's and not an empty table
  or a missing grant.
* **Through every route this process serves** (the ten ``/v1/triggers`` operations and
  ``receiveWebhook``): naming the other tenant's trigger is answered exactly as naming a trigger
  that does not exist -- the whole answer, status, every header but the per-request ones, and the
  body with only its request id masked. The other tenant's webhook answers a credential carried in
  any header exactly as it answers a random value in the same header.

Every answer is scanned for the other tenant's values (ids, tokens, header keys, credential
values and hashes), reported by label and never by value. **The echo allowance is empty**: no call
sends a value of the other tenant that a correct answer would repeat, so any of them in any answer
is a leak.

Everything is planted per test in fresh tenants, and nothing here changes the schema, so the module
is safe under ``pytest-xdist``. A wall planted out cannot be shown in-suite for the same reason (DDL
would reach every other test's connections); the pull request lists each one planted and the test
that then failed.
"""

import json
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from typing import Any

import httpx
import psycopg
import pytest
from oaf_kernel.ids import from_uuid, new_id

from oaf_triggers.app import create_app
from oaf_triggers.clients import UndeclaredSigning
from oaf_triggers.settings import Settings
from oaf_triggers.webhooks.handler import WebhookHandler
from tests.db.admin_support import Wiring
from tests.db.test_definers import OWNED
from tests.db.test_walls import READ_AS, TABLES, plant_everything
from tests.dbfixtures import SCHEMA, Credential, Planted, Rows, scoped, sha256

#: Every credential kind M1 issues that can reach this process, and the firing's own.
KINDS = ("session", "api_key", "run", "job", "file_link", "firing")
#: What each kind reads of its **own** tenant here (the control): the walls of 0001.
_EVERY_TABLE = frozenset(READ_AS)
_NO_JOB = frozenset({"webhook_endpoints", "schedules"})
OWN_READS: dict[str, frozenset[str]] = {
    "session": _EVERY_TABLE,
    "api_key": _EVERY_TABLE,
    "run": _EVERY_TABLE,
    "job": _EVERY_TABLE - _NO_JOB,
    "firing": _EVERY_TABLE - _NO_JOB,
    "file_link": frozenset(),
}
#: How many rows each tenant holds per table: ``plant_everything``'s one, plus the second trigger
#: and its endpoint, plus A80's real firing.
HELD = {
    **dict.fromkeys(READ_AS, 1),
    "triggers": 2,
    "webhook_endpoints": 2,
    "trigger_firings": 2,
}

#: Hex digits mapped into the local part's base32 alphabet (0, 1, 8, 9 are not in it).
_BASE32 = str.maketrans("0189", "abcd")

ENQUEUE = (
    "SELECT status, firing_id, run_id, credential "
    "FROM oaf.enqueue_webhook_firing(%s, %s, %s::jsonb)"
)


@dataclass
class Holdings:
    """One tenant's rows and credentials."""

    tenant: uuid.UUID
    hook: Planted
    other: Planted
    firing: uuid.UUID
    run: uuid.UUID
    credentials: dict[str, Credential]

    @property
    def triggers(self) -> list[uuid.UUID]:
        return [self.hook.trigger, self.other.trigger]

    def values(self) -> dict[str, str]:
        """Every value of this tenant an answer to the other tenant must never carry."""
        found: dict[str, str] = {}

        def ids(label: str, value: uuid.UUID, prefix: str | None = None) -> None:
            found[f"{label} (uuid)"] = str(value)
            found[f"{label} (hex)"] = value.hex
            if prefix is not None:
                found[f"{label} ({prefix})"] = from_uuid(value, prefix)

        ids("tenant", self.tenant, "ten")
        for name, hook in (("hook", self.hook), ("other hook", self.other)):
            ids(f"{name} trigger", hook.trigger, "trg")
            ids(f"{name} endpoint", hook.endpoint)
            found[f"{name} token"] = hook.token
            found[f"{name} header key"] = hook.header_key
        ids("firing", self.firing)
        ids("run", self.run, "run")
        for kind, credential in self.credentials.items():
            found[f"{kind} credential"] = credential.value
            found[f"{kind} credential hash"] = credential.hash
        return found


def hold(su: psycopg.Connection, worker: psycopg.Connection, rows: Rows) -> Holdings:
    tenant = rows.tenant()
    hook = plant_everything(su, rows, tenant)
    other = rows.webhook(tenant)
    found = worker.execute(ENQUEUE, (hook.endpoint, "isolation", '{"a": 1}')).fetchone()
    assert found is not None
    status, firing, run, bearer = found
    assert status == "start" and isinstance(bearer, str)
    firing_credential = Credential(bearer, sha256(bearer), tenant, "job")
    assert [h for h, _, live in rows.firing_credentials(firing) if live] == [firing_credential.hash]
    credentials = {kind: rows.credential(kind, tenant=tenant) for kind in KINDS if kind != "firing"}
    credentials["firing"] = firing_credential
    return Holdings(tenant, hook, other, firing, run, credentials)


def snapshot(su: psycopg.Connection, tenant: uuid.UUID) -> dict[str, list[str]]:
    """Every column of every row a tenant holds here, table by table."""
    return {
        table: [
            r[0]
            for r in su.execute(
                f"SELECT to_jsonb(r)::text FROM {SCHEMA}.{table} r WHERE tenant_id = %s ORDER BY 1",
                (tenant,),
            )
        ]
        for table in TABLES
    }


# ------------------------------------------------------------------------------ the database


class _Undo(Exception):
    """Raised inside a scoped transaction to roll back a write that went through."""


#: An update ``oaf_app`` holds the grant for, per table: it changes nothing even when it lands.
APP_UPDATES = {
    "triggers": "enabled = enabled",
    "webhook_endpoints": "timeout_s = timeout_s",
    "schedules": "every_minutes = every_minutes",
    "watchers": "interval_s = interval_s",
    "email_addresses": "sender_allowlist = sender_allowlist",
}
#: The columns ``oaf_worker`` may update (a firing job's outcome, a poll's state).
WORKER_UPDATES = {
    "trigger_firings": "updated_at = updated_at",
    "watchers": "last_error = last_error",
}


def inserts(tenant: uuid.UUID, trigger: uuid.UUID) -> list[tuple[str, str, tuple[Any, ...]]]:
    """(login, statement, parameters): one insert into every table either login may insert into,
    naming ``tenant`` and ``trigger``. A refused insert is ``InsufficientPrivilege``; anything else
    (it lands, or a key or constraint refuses it after the wall let it through) is not."""
    return [
        (
            "app",
            f"INSERT INTO {SCHEMA}.triggers (tenant_id, id, kind, target_kind, target_id, "
            "target_version, max_running, max_starts_per_minute, created_by_kind, created_by_id) "
            "VALUES (%s, gen_random_uuid(), 'webhook', 'diagnostic', 'diagnostic', 1, 1, 1, "
            "'user', 'usr_probe')",
            (tenant,),
        ),
        (
            "app",
            f"INSERT INTO {SCHEMA}.webhook_endpoints (tenant_id, id, trigger_id, hook_token, "
            "auth_mode) VALUES (%s, gen_random_uuid(), %s, %s, 'signature')",
            (tenant, trigger, secrets.token_urlsafe(32)),
        ),
        (
            "app",
            f"INSERT INTO {SCHEMA}.schedules (tenant_id, trigger_id, every_minutes, time_zone, "
            "next_fire_at) VALUES (%s, %s, 5, 'UTC', now())",
            (tenant, trigger),
        ),
        (
            "app",
            f"INSERT INTO {SCHEMA}.watchers (tenant_id, trigger_id, source, url, interval_s) "
            "VALUES (%s, %s, 'rss', 'https://example.invalid/probe', 60)",
            (tenant, trigger),
        ),
        (
            "worker",
            f"INSERT INTO {SCHEMA}.watcher_seen (tenant_id, trigger_id, item_key) "
            "VALUES (%s, %s, %s)",
            (tenant, trigger, secrets.token_hex(8)),
        ),
        (
            "app",
            f"INSERT INTO {SCHEMA}.outbox (tenant_id, trigger_id, type, payload) "
            "VALUES (%s, %s, 'trigger.trigger.updated', '{}'::jsonb)",
            (tenant, trigger),
        ),
        (
            "app",
            f"INSERT INTO {SCHEMA}.email_addresses (tenant_id, trigger_id, local_part) "
            "VALUES (%s, %s, %s)",
            (tenant, trigger, "a" * 4 + secrets.token_hex(8).translate(_BASE32)),
        ),
        (
            "worker",
            f"INSERT INTO {SCHEMA}.outbox (tenant_id, trigger_id, type, payload) "
            "VALUES (%s, %s, 'trigger.trigger.fired', '{}'::jsonb)",
            (tenant, trigger),
        ),
    ]


@dataclass
class Db:
    app: psycopg.Connection
    worker: psycopg.Connection

    def login(self, name: str) -> psycopg.Connection:
        return self.app if name == "app" else self.worker

    def counts(
        self, credential: Credential, claimed: uuid.UUID, mine: uuid.UUID, theirs: uuid.UUID
    ) -> tuple[str | None, dict[str, tuple[int, int]]]:
        """The kind the database names, and per table (rows of ``theirs``, rows of ``mine``)."""
        names: set[str | None] = set()
        found: dict[str, tuple[int, int]] = {}
        for table, login in READ_AS.items():
            conn = self.login(login)
            with scoped(conn, credential.hash, claimed) as named:
                names.add(named)
                row = conn.execute(
                    f"SELECT count(*) FILTER (WHERE tenant_id = %s), "
                    f"count(*) FILTER (WHERE tenant_id = %s) FROM {SCHEMA}.{table}",
                    (theirs, mine),
                ).fetchone()
                assert row is not None
                found[table] = (row[0], row[1])
        assert len(names) == 1, names
        return names.pop(), found

    def changed(self, login: str, credential: Credential, claimed: uuid.UUID, sql: str) -> int:
        """Rows an update or delete reached; rolled back whatever it reached."""
        conn = self.login(login)
        reached = 0
        try:
            with scoped(conn, credential.hash, claimed):
                reached = conn.execute(sql).rowcount
                raise _Undo
        except _Undo:
            pass
        return reached

    def insert(
        self,
        login: str,
        credential: Credential,
        claimed: uuid.UUID,
        sql: str,
        args: tuple[Any, ...],
    ) -> str:
        """``refused`` (the wall), ``landed`` (rolled back), or the error that stopped it."""
        conn = self.login(login)
        try:
            with scoped(conn, credential.hash, claimed):
                conn.execute(sql, args)
                raise _Undo
        except _Undo:
            return "landed"
        except psycopg.errors.InsufficientPrivilege:
            return "refused"
        except psycopg.Error as exc:
            return type(exc).__name__


def db_sweep(db: Db, me: Holdings, them: Holdings) -> list[str]:
    """Every way ``me``'s credentials reach ``them``'s rows; ``[]`` when none does."""
    out: list[str] = []
    for kind, credential in me.credentials.items():
        # Under its own tenant: nothing of theirs, and (the control) its own rows.
        named, seen = db.counts(credential, me.tenant, me.tenant, them.tenant)
        assert named == ("job" if kind == "firing" else kind), (kind, named)
        for table, (theirs, mine) in seen.items():
            if theirs:
                out.append(f"{kind} reads their {table}")
            expected = HELD[table] if table in OWN_READS[kind] else 0
            if mine != expected:
                out.append(f"control: {kind} reads {mine} of its own {table}, not {expected}")
        # Claiming their tenant: no credential at all, so no row of either.
        named, seen = db.counts(credential, them.tenant, me.tenant, them.tenant)
        if named is not None:
            out.append(f"{kind} claiming their tenant is a {named}")
        out += [
            f"{kind} claiming their tenant reads {table}" for table, n in seen.items() if any(n)
        ]
        for claimed, how in ((me.tenant, ""), (them.tenant, " claiming their tenant")):
            for table, change in APP_UPDATES.items():
                for verb, sql in (
                    ("updates", f"UPDATE {SCHEMA}.{table} SET {change}"),
                    ("deletes", f"DELETE FROM {SCHEMA}.{table}"),
                ):
                    where = f" WHERE tenant_id = '{them.tenant}'"
                    if db.changed("app", credential, claimed, sql + where):
                        out.append(f"{kind}{how} {verb} their {table}")
            for table, change in WORKER_UPDATES.items():
                sql = f"UPDATE {SCHEMA}.{table} SET {change} WHERE tenant_id = '{them.tenant}'"
                if db.changed("worker", credential, claimed, sql):
                    out.append(f"{kind}{how} updates their {table} as the worker")
            for login, sql, args in inserts(them.tenant, them.hook.trigger):
                got = db.insert(login, credential, claimed, sql, args)
                if got != "refused":
                    table = sql.split(f"{SCHEMA}.")[1].split(" ")[0]
                    out.append(f"{kind}{how} inserts into their {table} as {login}: {got}")
    return out


def test_no_credential_of_one_tenant_reaches_the_others_rows_in_any_table(
    su: psycopg.Connection, app: psycopg.Connection, worker: psycopg.Connection, rows: Rows
) -> None:
    one, two = hold(su, worker, rows), hold(su, worker, rows)
    covered = set(READ_AS) | {"outbox"}
    assert covered == set(TABLES), "a tenant table this sweep does not read or write"
    before = {t.tenant: snapshot(su, t.tenant) for t in (one, two)}
    assert all(before[t][table] for t in before for table in TABLES)  # every table holds rows

    db = Db(app, worker)
    assert db_sweep(db, one, two) == []
    assert db_sweep(db, two, one) == []
    assert {t.tenant: snapshot(su, t.tenant) for t in (one, two)} == before


def test_the_inserts_refused_across_tenants_land_in_the_callers_own(
    su: psycopg.Connection, app: psycopg.Connection, worker: psycopg.Connection, rows: Rows
) -> None:
    """The control for the inserts above: a session may make each of them in its own tenant, so
    their refusal is the wall's and not a missing grant or a malformed row."""
    me = hold(su, worker, rows)
    trigger = uuid.uuid4()
    su.execute(
        f"INSERT INTO {SCHEMA}.triggers (tenant_id, id, kind, target_kind, target_id, "
        "target_version, created_by_kind, created_by_id) VALUES (%s, %s, 'webhook', "
        "'diagnostic', 'diagnostic', 1, 'user', 'usr_planted')",
        (me.tenant, trigger),
    )
    db = Db(app, worker)
    session = me.credentials["session"]
    for login, sql, args in inserts(me.tenant, trigger):
        assert db.insert(login, session, me.tenant, sql, args) == "landed", (login, sql)
    for table, change in APP_UPDATES.items():
        sql = f"UPDATE {SCHEMA}.{table} SET {change} WHERE tenant_id = '{me.tenant}'"
        assert db.changed("app", session, me.tenant, sql) == HELD[table] + (table == "triggers")
    for table, change in WORKER_UPDATES.items():
        sql = f"UPDATE {SCHEMA}.{table} SET {change} WHERE tenant_id = '{me.tenant}'"
        assert db.changed("worker", session, me.tenant, sql) == HELD[table]


# ---------------------------------------------------------------------------------- the routes


#: Headers that differ per request whatever was asked, and the length (the body is compared whole).
PER_REQUEST_HEADERS = frozenset({"date", "x-request-id", "content-length"})
_MASK = "<per-request>"


def _drop_request_ids(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: (_MASK if k == "request_id" else _drop_request_ids(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_drop_request_ids(v) for v in value]
    return value


def _json(reply: httpx.Response) -> Any:
    try:
        return reply.json()
    except ValueError:
        return None


def shape(reply: httpx.Response) -> str:
    """The whole answer less its per-request values: a refusal that differs from its twin in
    status, any header, message, details or body shape differs here."""
    body = _json(reply)
    shaped = _drop_request_ids(body) if body is not None else reply.text
    headers = sorted(
        (k.lower(), v) for k, v in reply.headers.items() if k.lower() not in PER_REQUEST_HEADERS
    )
    return json.dumps({"status": reply.status_code, "headers": headers, "body": shaped})


@dataclass(frozen=True)
class Asked:
    operation_id: str
    credential: str
    target: str
    status: int
    code: str | None
    text: str
    shape: str
    body: Any


@dataclass
class Http:
    client: httpx.AsyncClient
    token: str
    operations: set[str]
    asked: list[Asked] = field(default_factory=list)

    async def call(
        self,
        operation_id: str,
        method: str,
        path: str,
        *,
        credential: str,
        target: str,
        headers: dict[str, str],
        **kw: Any,
    ) -> Asked:
        reply = await self.client.request(method, path, headers=headers, **kw)
        body = _json(reply)
        code = body.get("error", {}).get("code") if isinstance(body, dict) else None
        text = reply.text + "\n" + "\n".join(f"{k}: {v}" for k, v in reply.headers.items())
        asked = Asked(
            operation_id, credential, target, reply.status_code, code, text, shape(reply), body
        )
        self.asked.append(asked)
        return asked

    def leaks(self, them: Holdings) -> list[str]:
        out: list[str] = []
        for asked in self.asked:
            for label, value in them.values().items():
                if value and value in asked.text:
                    out.append(
                        f"{asked.operation_id} ({asked.credential}, {asked.target}): {label}"
                    )
        return out


@pytest.fixture
def service_token(su: psycopg.Connection) -> Iterator[str]:
    token = secrets.token_hex(32)
    su.execute(
        "INSERT INTO oaf.service_identities (service, token_hash) VALUES ('api', %s)",
        (sha256(token),),
    )
    try:
        yield token
    finally:
        su.execute("DELETE FROM oaf.service_identities WHERE token_hash = %s", (sha256(token),))


@pytest.fixture
async def http(wiring: Wiring, service_token: str) -> AsyncIterator[Http]:
    handler = WebhookHandler(
        engine=wiring.engine, worker_engine=wiring.worker, orchestrator=wiring.orchestrator
    )
    app = create_app(
        Settings(),
        engine=wiring.engine,
        service=wiring.service,
        hooks=handler,
        signing=UndeclaredSigning(),
    )
    # Every operation this process serves, from its own document: the sweep must reach each one.
    operations = {
        str(op["operationId"]) for item in app.openapi()["paths"].values() for op in item.values()
    }
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://triggers") as client:
        yield Http(client, service_token, operations)


def forwarded(token: str, credential: Credential, tenant: uuid.UUID) -> dict[str, str]:
    """What the gateway sends for a caller: its own token, the caller's hash and a tenant."""
    return {
        "Authorization": f"Service {token}",
        "OAF-On-Behalf-Of": f"{credential.hash};{from_uuid(tenant, 'ten')}",
        "OAF-Source": "ui",
    }


_NOT_FOUND = (404, "trigger.not_found")
_KIND = (403, "auth.credential_kind_not_accepted")
_UNAUTHENTICATED = (401, "auth.unauthenticated")
#: What naming a trigger the caller cannot see answers, by kind: pinned, not "any refusal".
#: Section 3 admits ``session`` and ``api_key`` (``delegation`` is phase 5's); every other kind is
#: refused at the door, before any trigger is looked for.
ADMIN_ANSWER = {
    "session": _NOT_FOUND,
    "api_key": _NOT_FOUND,
    "run": _KIND,
    "job": _KIND,
    "file_link": _KIND,
    "firing": _KIND,
}
BY_ID: dict[str, tuple[str, str, Any]] = {
    "getTrigger": ("GET", "", None),
    "updateTrigger": ("PATCH", "", {"max_running": 1}),
    "deleteTrigger": ("DELETE", "", None),
    "enableTrigger": ("POST", "/enable", None),
    "disableTrigger": ("POST", "/disable", None),
    "rotateTriggerSecret": ("POST", "/rotate-secret", None),
    "testTrigger": ("POST", "/test", {"input": {}}),
    "listTriggerFirings": ("GET", "/firings", None),
}
WEBHOOK = {
    "target": {"kind": "diagnostic", "id": "diagnostic", "version": 1},
    "webhook": {"auth_mode": "header_key"},
}
#: A body the webhook route refuses only once a call is authenticated (422), so a call that got
#: past the key would differ from its twin without starting anything.
NOT_JSON = b"not json"


def targets(me: Holdings, them: Holdings, kind: str) -> list[tuple[str, uuid.UUID]]:
    found = [("their trigger", them.hook.trigger), ("their other trigger", them.other.trigger)]
    if kind == "firing":
        # The firing's credential is bound to ``me.hook``; another trigger of its own tenant is
        # refused exactly as one that does not exist.
        found.append(("my other trigger", me.other.trigger))
    return found


async def admin_sweep(http: Http, su: psycopg.Connection, me: Holdings, them: Holdings) -> None:
    for kind, credential in me.credentials.items():
        for claim, tenant in (("", me.tenant), (" claiming their tenant", them.tenant)):
            label = kind + claim
            headers = forwarded(http.token, credential, tenant)
            expected = ADMIN_ANSWER[kind] if tenant == me.tenant else _UNAUTHENTICATED
            for operation_id, (method, suffix, body) in BY_ID.items():
                kw = {} if body is None else {"json": body}
                missing = await http.call(
                    operation_id,
                    method,
                    f"/v1/triggers/{new_id('trg')}{suffix}",
                    credential=label,
                    target="missing",
                    headers=headers,
                    **kw,
                )
                assert (missing.status, missing.code) == expected, (operation_id, label, missing)
                for target, trigger in targets(me, them, kind):
                    await http.call(
                        operation_id,
                        method,
                        f"/v1/triggers/{from_uuid(trigger, 'trg')}{suffix}",
                        credential=label,
                        target=target,
                        headers=headers,
                        **kw,
                    )
            listed = await http.call(
                "listTriggers",
                "GET",
                "/v1/triggers",
                credential=label,
                target="all",
                headers=headers,
            )
            if expected == _NOT_FOUND:
                assert listed.status == 200, listed
                shown = {item["id"] for item in listed.body["items"]}
                assert shown == {from_uuid(t, "trg") for t in me.triggers}, label
            else:
                assert (listed.status, listed.code) == expected, (label, listed)
    # Creation names nothing of anyone's; what it makes must be the caller's. After the listings,
    # so each listing above is exactly the planted triggers.
    for kind, credential in me.credentials.items():
        for claim, tenant in (("", me.tenant), (" claiming their tenant", them.tenant)):
            created = await http.call(
                "createTrigger",
                "POST",
                "/v1/triggers",
                credential=kind + claim,
                target="new",
                headers=forwarded(http.token, credential, tenant),
                json=WEBHOOK,
            )
            expected = ADMIN_ANSWER[kind] if tenant == me.tenant else _UNAUTHENTICATED
            if expected == _NOT_FOUND:
                assert created.status == 201, created
                new = uuid.UUID(hex=created.body["trigger"]["id"].removeprefix("trg_"))
                owner = su.execute(
                    f"SELECT tenant_id FROM {SCHEMA}.triggers WHERE id = %s", (new,)
                ).fetchone()
                assert owner == (me.tenant,), kind
            else:
                assert (created.status, created.code) == expected, (kind + claim, created)


#: Where a sender could put a platform credential on a webhook call.
CARRIERS = ("bearer", "cookie", "on-behalf-of", "header key")


def carry(carrier: str, value: str, hashed: str, tenant: uuid.UUID) -> dict[str, str]:
    if carrier == "bearer":
        return {"Authorization": f"Bearer {value}"}
    if carrier == "cookie":
        return {"Cookie": f"oaf_session={value}"}
    if carrier == "on-behalf-of":
        return {"OAF-On-Behalf-Of": f"{hashed};{from_uuid(tenant, 'ten')}"}
    return {"OAF-Webhook-Key": value}


async def hook_sweep(http: Http, me: Holdings, them: Holdings) -> None:
    """Every credential of ``me``'s, in every carrier, on ``them``'s webhooks (and, for the firing's
    credential, on ``me``'s other webhook), each against the same call with a random value."""
    hooks = [("their hook", them.hook), ("their other hook", them.other)]
    for kind, credential in me.credentials.items():
        aimed = hooks + ([("my other hook", me.other)] if kind == "firing" else [])
        for target, hook in aimed:
            for carrier in CARRIERS:
                random_value, random_hash = secrets.token_urlsafe(32), secrets.token_hex(32)
                for who, value, hashed in (
                    ("random", random_value, random_hash),
                    (kind, credential.value, credential.hash),
                ):
                    await http.call(
                        "receiveWebhook",
                        "POST",
                        f"/v1/hooks/{hook.token}",
                        credential=f"{who} as {carrier}",
                        target=target,
                        headers=carry(carrier, value, hashed, me.tenant),
                        content=NOT_JSON,
                    )
    # Their webhook opened with my own webhook's key, against a random key.
    for target, hook in hooks:
        for who, key in (
            ("random", secrets.token_urlsafe(32)),
            ("my header key", me.hook.header_key),
        ):
            await http.call(
                "receiveWebhook",
                "POST",
                f"/v1/hooks/{hook.token}",
                credential=f"{who} as header key",
                target=target,
                headers={"OAF-Webhook-Key": key},
                content=NOT_JSON,
            )


def admin_differences(http: Http) -> list[str]:
    """Each call naming a trigger the caller cannot see whose whole answer differs from the same
    call naming a trigger that does not exist. Status and code only: the differing answer may
    carry the victim's values."""
    baseline = {
        (a.operation_id, a.credential): a.shape for a in http.asked if a.target == "missing"
    }
    return [
        f"{a.operation_id} ({a.credential}, {a.target}): {a.status} {a.code}"
        for a in http.asked
        if a.operation_id in BY_ID
        and a.target != "missing"
        and a.shape != baseline[(a.operation_id, a.credential)]
    ]


def hook_differences(http: Http) -> list[str]:
    """Each webhook call carrying a credential or key of the caller's whose whole answer differs
    from the same call carrying a random value (and that answer must be the plain 401)."""
    out: list[str] = []
    calls = [a for a in http.asked if a.operation_id == "receiveWebhook"]
    for asked in calls:
        if asked.credential.startswith("random as "):
            assert (asked.status, asked.code) == (401, "webhook.unauthenticated"), asked
            continue
        carrier = asked.credential.split(" as ", 1)[1]
        twin = next(
            a
            for a in reversed(calls[: calls.index(asked)])
            if a.target == asked.target and a.credential == f"random as {carrier}"
        )
        if asked.shape != twin.shape:
            out.append(
                f"receiveWebhook ({asked.credential}, {asked.target}): {asked.status} {asked.code}"
            )
    return out


async def test_no_route_answers_one_tenant_about_the_others_triggers(
    http: Http, wiring: Wiring, su: psycopg.Connection, worker: psycopg.Connection
) -> None:
    rows = wiring.rows
    one, two = hold(su, worker, rows), hold(su, worker, rows)
    before = {t.tenant: snapshot(su, t.tenant) for t in (one, two)}

    for me, them in ((one, two), (two, one)):
        http.asked.clear()
        await admin_sweep(http, su, me, them)
        await hook_sweep(http, me, them)
        assert admin_differences(http) == []
        assert hook_differences(http) == []
        assert http.leaks(them) == []
        exercised = {a.operation_id for a in http.asked}
        assert exercised == http.operations, http.operations ^ exercised

    # Nothing of either tenant moved; no run was started and no secret touched.
    after = {t.tenant: snapshot(su, t.tenant) for t in (one, two)}
    for t in (one, two):
        created = [r for r in after[t.tenant]["triggers"] if r not in before[t.tenant]["triggers"]]
        assert len(created) == 2  # the session's and the API key's createTrigger
        for table in TABLES:
            kept = [r for r in after[t.tenant][table] if r in before[t.tenant][table]]
            assert kept == before[t.tenant][table], table
        assert len(after[t.tenant]["trigger_firings"]) == HELD["trigger_firings"]
    assert wiring.orchestrator.starts == []
    assert wiring.vault.replaced == [] and wiring.vault.deleted == []


async def test_the_comparison_sees_a_door_that_opens(
    http: Http, wiring: Wiring, su: psycopg.Connection, worker: psycopg.Connection
) -> None:
    """The controls for the comparisons above: the same calls by the trigger's own tenant answer
    differently from the missing-id twin and from the random-key twin, so an equal answer is the
    wall's and not a comparison too coarse to see anything."""
    me = hold(su, worker, wiring.rows)
    session = forwarded(http.token, me.credentials["session"], me.tenant)
    trigger = from_uuid(me.hook.trigger, "trg")
    for suffix in ("", "/firings"):
        own = await http.call(
            "getTrigger",
            "GET",
            f"/v1/triggers/{trigger}{suffix}",
            credential="session",
            target="own",
            headers=session,
        )
        missing = await http.call(
            "getTrigger",
            "GET",
            f"/v1/triggers/{new_id('trg')}{suffix}",
            credential="session",
            target="missing",
            headers=session,
        )
        assert own.status == 200 and missing.status == 404
        assert own.shape != missing.shape
    keyed = await http.call(
        "receiveWebhook",
        "POST",
        f"/v1/hooks/{me.hook.token}",
        credential="own key",
        target="own",
        headers={"OAF-Webhook-Key": me.hook.header_key},
        content=NOT_JSON,
    )
    random = await http.call(
        "receiveWebhook",
        "POST",
        f"/v1/hooks/{me.hook.token}",
        credential="random",
        target="own",
        headers={"OAF-Webhook-Key": secrets.token_urlsafe(32)},
        content=NOT_JSON,
    )
    assert (keyed.status, keyed.code) == (422, "request.validation")
    assert (random.status, random.code) == (401, "webhook.unauthenticated")
    assert keyed.shape != random.shape
    # And the scan reads what it is given: an answer that carried the trigger id is reported.
    assert http.leaks(me) != []
    assert wiring.orchestrator.starts == []


@pytest.mark.parametrize("writer", ["worker", "firing"])
def test_a_firing_credential_acts_on_no_trigger_of_another_tenant(
    su: psycopg.Connection,
    app: psycopg.Connection,
    worker: psycopg.Connection,
    rows: Rows,
    request: pytest.FixtureRequest,
    writer: str,
) -> None:
    """The firing job's own writes (contract M11 section 2: the outcome on its firing row and the
    event), aimed at another tenant's trigger under the firing's bound credential, as each login
    that makes them: the webhook handler's ``oaf_worker`` and the schedule loop's
    ``oaf_triggers_worker`` (oaf-triggers#24). Its own firing is the control."""
    me, them = hold(su, worker, rows), hold(su, worker, rows)
    firing = me.credentials["firing"]
    db = Db(app, request.getfixturevalue(writer))
    outcome = "UPDATE {s}.trigger_firings SET outcome = outcome, payload = payload WHERE {w}"
    assert (
        db.changed("worker", firing, me.tenant, outcome.format(s=SCHEMA, w=f"id = '{me.firing}'"))
        == 1
    )
    for where in (f"id = '{them.firing}'", f"trigger_id = '{them.hook.trigger}'"):
        assert db.changed("worker", firing, me.tenant, outcome.format(s=SCHEMA, w=where)) == 0
        assert db.changed("worker", firing, them.tenant, outcome.format(s=SCHEMA, w=where)) == 0
    event = (
        f"INSERT INTO {SCHEMA}.outbox (tenant_id, trigger_id, type, payload) "
        "VALUES (%s, %s, 'trigger.trigger.fired', '{}'::jsonb)"
    )
    assert db.insert("worker", firing, me.tenant, event, (me.tenant, me.hook.trigger)) == "landed"
    for claimed in (me.tenant, them.tenant):
        got = db.insert("worker", firing, claimed, event, (them.tenant, them.hook.trigger))
        assert got == "refused", claimed
    # Their trigger and its firing history are invisible to it, as to every credential of mine:
    # read as the writing login itself, the two tables the firing loop reads.
    conn = db.login("worker")
    seen: dict[str, tuple[int, int]] = {}
    for table in ("triggers", "trigger_firings"):
        with scoped(conn, firing.hash, me.tenant):
            row = conn.execute(
                f"SELECT count(*) FILTER (WHERE tenant_id = %s), "
                f"count(*) FILTER (WHERE tenant_id = %s) FROM {SCHEMA}.{table}",
                (them.tenant, me.tenant),
            ).fetchone()
        assert row is not None
        seen[table] = (row[0], row[1])
    assert seen["triggers"][0] == 0 and seen["trigger_firings"][0] == 0
    assert seen["triggers"][1] == HELD["triggers"]


# ------------------------------------------------------------------- the crossings of the wall

#: Every M11 definer owned by a ``BYPASSRLS`` role that a login answering a request or a firing
#: (``oaf_app``, ``oaf_worker``, and since oaf-triggers#24 the schedule loop's
#: ``oaf_triggers_worker``) may execute, and what it crosses the wall for. The wall's design
#: is not that nothing crosses it but that every crossing is pinned and named, so this list is
#: measured against the catalogue: a crossing that arrives without a line here fails.
CROSSINGS: dict[str, str] = {
    "oaf.resolve_webhook_endpoint(text)": (
        "A79: the live endpoint a URL token names, before any credential exists; answers no "
        "tenant and no trigger id (test_definers)"
    ),
    "oaf.enqueue_webhook_firing(uuid,text,jsonb)": (
        "A80: keyed on the endpoint row A79 answered; the firing's tenant is the trigger's row's, "
        "and its credential is bound to that one firing (test_definers, test_webhooks)"
    ),
    "oaf.firing_outcome(uuid)": (
        "A100: keyed on the firing's random id; revokes and records, answers only committed and "
        "the run id"
    ),
    "oaf.firing_binding(uuid)": (
        "A97: the firing's tenant and trigger for the handler, keyed on the firing's random id "
        "(0003)"
    ),
    "oaf.enqueue_trigger_run(uuid,text)": (
        "A14: the test button, for a session or API key, on a trigger of the caller's own "
        "tenant only (test_definers: another tenant's trigger is trigger.not_found)"
    ),
    "m11_triggers.read_outbox(bigint,integer)": (
        "A76: event ids across the installation, never a payload (R38); the event worker's "
        "alone since 0008 (test_event_definers), and its body refuses every other login"
    ),
    "m11_triggers.enqueue_event_job(uuid,text)": "A77: takes the tenant from the event row",
    "oaf.enqueue_due_schedules()": (
        "A81: every due schedule across tenants, keyed on the schedule rows; each firing row and "
        "job takes its tenant from its schedule's row, and it answers counts only (test_schedules)"
    ),
    "oaf.enqueue_watcher_polls()": (
        "A16: every due watcher across tenants, keyed on the watcher rows; answers a count only "
        "and writes each job's tenant from the row (test_watchers)"
    ),
    "m11_triggers.record_watcher_firing(uuid,text,jsonb)": (
        "one item's firing under a job credential, on a watcher trigger of that credential's own "
        "tenant only (test_watchers: another tenant's trigger is not_found)"
    ),
    "oaf.bound_trigger_target()": (
        "0009: M9's read of a firing's pin, keyed on the calling credential's own live firing "
        "binding (never an argument), on a trigger of the caller's tenant only; answers the four "
        "pin columns (test_bound_trigger_target: B's pin never reaches A's job, nor another "
        "tenant's trigger)"
    ),
    "oaf.resolve_email_address(text,text)": (
        "0011: the SMTP listener's RCPT step before any credential exists, keyed on the address's "
        "random local part; answers one word (off, unknown, sender_not_allowed, accept), never a "
        "tenant or a trigger, and unknown alike for a turned-off trigger and a suspended tenant "
        "(test_inbound_email)"
    ),
    "oaf.enqueue_email_intake(text,text,text,bytea)": (
        "A17: the listener's DATA step, keyed on the address row its local part finds; the "
        "firing and its job take their tenant from that row, and it answers one word "
        "(test_inbound_email)"
    ),
}

#: The security-definer functions that are M11's: in its schema, owned by one of its roles, or
#: reading its tables. With the owner, whether it bypasses the wall, and who may execute it.
M11_DEFINERS = """
SELECT p.oid::regprocedure::text, r.rolbypassrls OR r.rolsuper,
       has_function_privilege('oaf_app', p.oid, 'EXECUTE'),
       has_function_privilege('oaf_worker', p.oid, 'EXECUTE')
       OR has_function_privilege('oaf_triggers_worker', p.oid, 'EXECUTE')
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  JOIN pg_roles r ON r.oid = p.proowner
 WHERE p.prosecdef
   AND (n.nspname = 'm11_triggers' OR r.rolname LIKE 'm11\\_%' OR p.prosrc LIKE '%m11_triggers.%')
"""


def test_every_m11_crossing_of_the_wall_is_pinned_and_named(su: psycopg.Connection) -> None:
    found = su.execute(M11_DEFINERS).fetchall()
    assert found, "the definer query found nothing, so nothing below could fail"
    # Every M11 definer is pinned, owner and grantees, by test_definers' OWNED.
    assert {signature for signature, *_ in found} == set(OWNED)
    reachable = {
        signature for signature, bypasses, app, worker in found if bypasses and (app or worker)
    }
    assert reachable == set(CROSSINGS), (
        f"unnamed: {sorted(reachable - set(CROSSINGS))}; "
        f"named but unreachable: {sorted(set(CROSSINGS) - reachable)}"
    )
