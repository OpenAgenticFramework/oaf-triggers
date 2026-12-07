# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The administration service against Postgres (contract M11 section 2, oaf-triggers#1 slice 2).

Each test drives ``TriggerService`` as ``oaf_app`` (and ``oaf_worker`` for a firing's own steps),
with a credential planted in ``oaf.credentials`` exactly as the gateway would forward it, and reads
the answer back as the superuser. The other modules are the recording stand-ins of
``admin_support``.
"""

import logging
import re
import uuid
from typing import Any

import psycopg
import pytest
from oaf_kernel.contracts.m11_triggers import (
    ConnectorWatcher,
    ScheduleSpec,
    TriggerCreate,
    TriggerFilter,
    TriggerTarget,
    TriggerUpdate,
    WatcherSpec,
    WebhookSpec,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from sqlalchemy import text

from oaf_triggers.admin import service as admin_service
from tests.db.admin_support import (
    AGENT_PIN,
    PUBLIC_URL,
    Wiring,
    context,
    plant_node,
    repin,
    sha256,
    trigger_uuid,
)
from tests.dbfixtures import commit_run

DIAGNOSTIC = TriggerTarget(kind="diagnostic", id="diagnostic", version=1)


def webhook(auth_mode: str = "signature", **kw: Any) -> TriggerCreate:
    return TriggerCreate(target=DIAGNOSTIC, webhook=WebhookSpec(auth_mode=auth_mode), **kw)  # type: ignore[arg-type]


def schedule(**kw: Any) -> TriggerCreate:
    spec = {"time_zone": "Europe/Madrid", "daily_at": "09:00", **kw}
    return TriggerCreate(target=DIAGNOSTIC, schedule=ScheduleSpec(**spec))


def row_text(su: psycopg.Connection, trigger: uuid.UUID) -> str:
    """Every column of every row this module keeps for one trigger, as one string."""
    out = []
    for table in ("triggers", "webhook_endpoints", "schedules", "watchers", "outbox"):
        key = "id" if table == "triggers" else "trigger_id"
        for found in su.execute(
            f"SELECT to_jsonb(r)::text FROM m11_triggers.{table} r WHERE {key} = %s", (trigger,)
        ):
            out.append(found[0])
    return "\n".join(out)


def events(su: psycopg.Connection, trigger: uuid.UUID) -> list[tuple[str, dict[str, Any]]]:
    return [
        (t, p)
        for t, p in su.execute(
            "SELECT type, payload FROM m11_triggers.outbox WHERE trigger_id = %s ORDER BY seq",
            (trigger,),
        )
    ]


# --- create, and the secret shown once -------------------------------------------------------


async def test_signature_webhook_secret_goes_to_m3_and_only_its_handle_is_kept(
    wiring: Wiring, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    tenant, ctx = wiring.tenant_ctx()
    trigger, issued = await wiring.service.create_trigger(ctx, webhook())
    assert issued is not None and issued.trigger_id == trigger.id
    value = issued.secret.get_secret_value()
    assert len(value) >= 43
    tid = trigger_uuid(trigger.id)

    endpoint_id, secret_id, key_hash, token = wiring.su.execute(
        "SELECT id, secret_id, header_key_hash, hook_token FROM m11_triggers.webhook_endpoints "
        "WHERE trigger_id = %s",
        (tid,),
    ).fetchone()
    stored = wiring.vault.secrets[secret_id]
    # M3 holds the value, for webhook signing, bound to this endpoint row.
    assert (stored.value, stored.purpose, stored.bound_ref) == (
        value,
        "webhook_signing",
        str(endpoint_id),
    )
    assert stored.tenant == ctx.tenant_id
    assert key_hash is None
    # This module holds no value and no hash of it, in any row, event or log line.
    kept = row_text(wiring.su, tid)
    assert value not in kept and sha256(value) not in kept
    assert value not in caplog.text
    assert trigger.url == f"{PUBLIC_URL}/v1/hooks/{token}"
    assert "secret" not in trigger.model_dump_json()
    assert value not in repr(issued) and value not in str(issued)
    assert [t for t, _ in events(wiring.su, tid)] == ["trigger.trigger.created"]


async def test_header_key_webhook_keeps_only_the_keys_hash(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    trigger, issued = await wiring.service.create_trigger(ctx, webhook("header_key"))
    assert issued is not None
    value = issued.secret.get_secret_value()
    key_hash, secret_id = wiring.su.execute(
        "SELECT header_key_hash, secret_id FROM m11_triggers.webhook_endpoints "
        "WHERE trigger_id = %s",
        (trigger_uuid(trigger.id),),
    ).fetchone()
    assert key_hash == sha256(value) and secret_id is None
    assert wiring.vault.secrets == {}
    assert value not in row_text(wiring.su, trigger_uuid(trigger.id)).replace(key_hash, "")


async def test_secret_is_never_returned_by_get_or_list(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    trigger, issued = await wiring.service.create_trigger(ctx, webhook())
    assert issued is not None
    value = issued.secret.get_secret_value()
    got = await wiring.service.get_trigger(ctx, trigger.id)
    listed = await wiring.service.list_triggers(ctx, TriggerFilter(), PageParams())
    assert got == trigger
    for shown in (got.model_dump_json(), listed.model_dump_json()):
        assert value not in shown and "sec_" not in shown


async def test_a_failed_insert_takes_its_new_secret_out_of_m3(
    wiring: Wiring, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant, ctx = wiring.tenant_ctx()

    def fails(row: Any) -> Any:
        raise RuntimeError("the transaction fails after the rows are written")

    # The secret is created in M3 before the rows; a transaction that then fails must not leave
    # it behind with no endpoint to name it.
    monkeypatch.setattr(wiring.service, "_view", fails)
    with pytest.raises(RuntimeError):
        await wiring.service.create_trigger(ctx, webhook())
    assert wiring.vault.secrets == {} and len(wiring.vault.deleted) == 1
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.triggers WHERE tenant_id = %s", (tenant,)
    ).fetchone() == (0,)


# --- what phase 2 refuses --------------------------------------------------------------------


async def test_diagnostic_target_needs_an_admin(wiring: Wiring) -> None:
    tenant, ctx = wiring.tenant_ctx()
    wiring.identity.refuse.add("run.start_diagnostic")
    with pytest.raises(ApiError) as refused:
        await wiring.service.create_trigger(ctx, webhook())
    assert refused.value.code == "auth.forbidden"
    assert wiring.vault.secrets == {}
    count = wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.triggers WHERE tenant_id = %s", (tenant,)
    ).fetchone()
    assert count == (0,)


async def test_connector_triggers_are_not_available_yet(
    wiring: Wiring,
) -> None:
    # Workflow targets are served since oaf-triggers#5 (tests/db/test_workflow_triggers.py), email
    # triggers since oaf-triggers#6 (tests/db/test_inbound_email.py).
    _, ctx = wiring.tenant_ctx()
    cases = [
        TriggerCreate(target=DIAGNOSTIC, watcher=WatcherSpec(source="rss", connection_id="con_x")),
    ]
    for case in cases:
        with pytest.raises(ApiError) as refused:
            await wiring.service.create_trigger(ctx, case)
        assert refused.value.code == "trigger.kind_not_available"


async def test_imap_watcher_refused_as_an_unavailable_watcher_kind(wiring: Wiring) -> None:
    """P4S-30: ``imap.new_message`` is in the type and in the fake and has **no** poller in phase 4
    -- R8 sends every watcher poll through M10's HTTP egress proxy and no IMAP egress route exists,
    and M10's `mail` broker route does not change that (P4S-42: it needs a box and a broker token,
    and a poll has neither). So creating one answers ``watcher.kind_unavailable`` (400), the code
    the kernel's own M11 suite asserts, and not the blanket 409 every unserved kind shares: this one
    is not "not built yet in this installation", it is a kind this phase does not have at all.

    **The other two connector kinds are served now** (oaf-triggers#7's second half), and this is
    the test its earlier form said would change when they landed: they create a trigger, and the
    row carries the kind, the connection and the kind's own parameters.
    """
    _, ctx = wiring.tenant_ctx()
    # ``conn_`` and 32 hex: the earlier form of this test wrote ``con_``, and every assertion in
    # it passed, because the refusal came before anything parsed the id. The two kinds becoming
    # servable is what made the same constant answer ``request.bad_id``.
    connection = "conn_" + "1" * 32
    imap = TriggerCreate(
        target=DIAGNOSTIC,
        watcher=WatcherSpec(
            source=ConnectorWatcher(kind="imap.new_message", params={"mailbox": "INBOX"}),
            connection_id=connection,
        ),
    )
    with pytest.raises(ApiError) as refused:
        await wiring.service.create_trigger(ctx, imap)
    assert (refused.value.code, refused.value.status) == ("watcher.kind_unavailable", 400)

    for kind, params in (
        ("gmail.new_message", {"query": "in:inbox is:unread"}),
        ("github.new_issue", {"repository": "acme/widgets"}),
    ):
        made, issued = await wiring.service.create_trigger(
            ctx,
            TriggerCreate(
                target=DIAGNOSTIC,
                watcher=WatcherSpec(
                    source=ConnectorWatcher(kind=kind, params=params), connection_id=connection
                ),
            ),
        )
        # A watcher has no secret of its own: its poll uses the connection's, through M3.
        assert issued is None, kind
        row = wiring.su.execute(
            "SELECT source, url, connection_id, params FROM m11_triggers.watchers "
            "WHERE trigger_id = %s",
            (trigger_uuid(made.id),),
        ).fetchone()
        assert row is not None, kind
        source, url, connection_id, stored = row
        assert source == kind, kind
        # A connector watcher polls what its connection says, so no URL is stored and the
        # connection is the uuid the public ``conn_`` id names (0012 retyped this column).
        assert url is None, kind
        assert connection_id == uuid.UUID(connection.removeprefix("conn_")), kind
        assert stored == params, kind


async def test_schedule_is_validated_and_stored_with_its_next_slot(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    for bad, code in (
        ({"time_zone": "Mars/Olympus"}, "trigger.time_zone_invalid"),
        ({"daily_at": None, "cron": "61 * * * *"}, "trigger.schedule_invalid"),
        ({"daily_at": "9:00"}, "trigger.schedule_invalid"),
    ):
        with pytest.raises(ApiError) as refused:
            await wiring.service.create_trigger(ctx, schedule(**bad))
        assert refused.value.code == code
    trigger, issued = await wiring.service.create_trigger(ctx, schedule())
    assert issued is None and trigger.url is None
    zone, daily_at, next_fire = wiring.su.execute(
        "SELECT time_zone, daily_at, next_fire_at AT TIME ZONE 'Europe/Madrid' "
        "FROM m11_triggers.schedules WHERE trigger_id = %s",
        (trigger_uuid(trigger.id),),
    ).fetchone()
    assert (zone, daily_at, next_fire.hour, next_fire.minute) == ("Europe/Madrid", "09:00", 9, 0)


async def test_watcher_url_must_be_an_http_address(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    for url in ("file:///etc/passwd", "ftp://example.com/feed", "https://user@example.com/"):
        with pytest.raises(ApiError) as refused:
            await wiring.service.create_trigger(
                ctx, TriggerCreate(target=DIAGNOSTIC, watcher=WatcherSpec(source="rss", url=url))
            )
        assert refused.value.code == "request.validation"
    created, _ = await wiring.service.create_trigger(
        ctx,
        TriggerCreate(
            target=DIAGNOSTIC, watcher=WatcherSpec(source="rss", url="https://example.com/feed")
        ),
    )
    assert created.kind == "watcher"


# --- the credential kinds: file_link and job are refused -------------------------------------


@pytest.mark.parametrize("kind", ["file_link", "job"])
async def test_a_file_link_or_job_credential_reaches_no_administration(
    wiring: Wiring, kind: str
) -> None:
    tenant, owner = wiring.tenant_ctx()
    trigger, _ = await wiring.service.create_trigger(owner, webhook("header_key"))
    other = context(wiring.rows.credential(kind, tenant=tenant))
    calls_before = len(wiring.identity.calls)
    service = wiring.service
    attempts = [
        service.create_trigger(other, webhook("header_key")),
        service.get_trigger(other, trigger.id),
        service.list_triggers(other, TriggerFilter(), PageParams()),
        service.update_trigger(other, trigger.id, TriggerUpdate(max_running=1)),
        service.set_trigger_enabled(other, trigger.id, False),
        service.rotate_webhook_secret(other, trigger.id),
        service.fire_test(other, trigger.id, {}),
        service.list_trigger_firings(other, trigger.id, PageParams()),
        service.delete_trigger(other, trigger.id),
    ]
    for attempt in attempts:
        with pytest.raises(ApiError) as refused:
            await attempt
        assert refused.value.code == "auth.credential_kind_not_accepted"
    # Refused before M1 was even asked, and nothing changed.
    assert len(wiring.identity.calls) == calls_before
    assert wiring.orchestrator.starts == []
    assert (await service.get_trigger(owner, trigger.id)) == trigger
    assert [t for t, _ in events(wiring.su, trigger_uuid(trigger.id))] == [
        "trigger.trigger.created"
    ]


# --- another tenant's trigger is not there -----------------------------------------------------


async def test_another_tenants_trigger_answers_not_found_everywhere(wiring: Wiring) -> None:
    _, owner = wiring.tenant_ctx()
    _, stranger = wiring.tenant_ctx()
    trigger, issued = await wiring.service.create_trigger(owner, webhook())
    assert issued is not None
    tid = trigger_uuid(trigger.id)
    before = row_text(wiring.su, tid)
    service = wiring.service
    attempts = [
        service.get_trigger(stranger, trigger.id),
        service.update_trigger(stranger, trigger.id, TriggerUpdate(max_running=1)),
        service.set_trigger_enabled(stranger, trigger.id, False),
        service.set_trigger_enabled(stranger, trigger.id, True),
        service.rotate_webhook_secret(stranger, trigger.id),
        service.fire_test(stranger, trigger.id, {}),
        service.list_trigger_firings(stranger, trigger.id, PageParams()),
        service.delete_trigger(stranger, trigger.id),
    ]
    for attempt in attempts:
        with pytest.raises(ApiError) as refused:
            await attempt
        assert refused.value.code == "trigger.not_found"
    listed = await service.list_triggers(stranger, TriggerFilter(), PageParams())
    assert listed.items == []
    # Nothing of the owner's moved: rows, events, secret, and no run was started.
    assert row_text(wiring.su, tid) == before
    assert wiring.vault.replaced == [] and wiring.vault.deleted == []
    assert wiring.vault.secrets[next(iter(wiring.vault.secrets))].value == (
        issued.secret.get_secret_value()
    )
    assert wiring.orchestrator.starts == []


# --- update, enable, disable, delete -----------------------------------------------------------


async def test_update_changes_limits_and_the_spec_it_names(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    updated = await wiring.service.update_trigger(
        ctx, hook.id, TriggerUpdate(max_running=3, response_mode="with_result")
    )
    assert updated.limits.max_running == 3
    assert updated.limits.max_starts_per_minute == 60
    assert updated.spec_view["response_mode"] == "with_result"
    mode = wiring.su.execute(
        "SELECT response_mode FROM m11_triggers.webhook_endpoints WHERE trigger_id = %s",
        (trigger_uuid(hook.id),),
    ).fetchone()
    assert mode == ("with_result",)
    for wrong in (TriggerUpdate(interval_s=120), TriggerUpdate(schedule=schedule().schedule)):
        with pytest.raises(ApiError) as refused:
            await wiring.service.update_trigger(ctx, hook.id, wrong)
        assert refused.value.code == "request.validation"

    timed, _ = await wiring.service.create_trigger(ctx, schedule())
    await wiring.service.update_trigger(
        ctx, timed.id, TriggerUpdate(schedule=ScheduleSpec(time_zone="UTC", every_minutes=15))
    )
    found = wiring.su.execute(
        "SELECT every_minutes, daily_at, time_zone, "
        "extract(minute FROM next_fire_at)::int %% 15 FROM m11_triggers.schedules "
        "WHERE trigger_id = %s",
        (trigger_uuid(timed.id),),
    ).fetchone()
    assert found == (15, None, "UTC", 0)
    assert "trigger.trigger.updated" in [t for t, _ in events(wiring.su, trigger_uuid(timed.id))]


async def test_enable_and_disable_are_a_persons_decision(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    tid = trigger_uuid(hook.id)
    wiring.su.execute(
        "UPDATE m11_triggers.triggers SET enabled = false, disabled_by_suspension = true "
        "WHERE id = %s",
        (tid,),
    )
    on = await wiring.service.set_trigger_enabled(ctx, hook.id, True)
    assert on.enabled
    assert wiring.su.execute(
        "SELECT disabled_by_suspension FROM m11_triggers.triggers WHERE id = %s", (tid,)
    ).fetchone() == (False,)
    # Turning a diagnostic trigger off needs no admin; turning it on does.
    wiring.identity.refuse.add("run.start_diagnostic")
    off = await wiring.service.set_trigger_enabled(ctx, hook.id, False)
    assert not off.enabled
    with pytest.raises(ApiError) as refused:
        await wiring.service.set_trigger_enabled(ctx, hook.id, True)
    assert refused.value.code == "auth.forbidden"
    found = events(wiring.su, tid)
    assert [t for t, _ in found][-2:] == ["trigger.trigger.enabled", "trigger.trigger.disabled"]
    assert found[-1][1] == {"trigger_id": hook.id, "by": ctx.actor.id}


async def test_delete_stops_the_url_at_once_and_removes_the_secret(
    wiring: Wiring, worker: psycopg.Connection
) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    tid = trigger_uuid(hook.id)
    token = hook.url.rsplit("/", 1)[1] if hook.url else ""
    assert worker.execute("SELECT * FROM oaf.resolve_webhook_endpoint(%s)", (token,)).fetchall()
    (secret_id,) = wiring.vault.secrets
    await wiring.service.delete_trigger(ctx, hook.id)
    assert (
        worker.execute("SELECT * FROM oaf.resolve_webhook_endpoint(%s)", (token,)).fetchall() == []
    )
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.webhook_endpoints WHERE trigger_id = %s", (tid,)
    ).fetchone() == (0,)
    assert wiring.vault.deleted == [secret_id] and wiring.vault.secrets == {}
    assert [t for t, _ in events(wiring.su, tid)][-1] == "trigger.trigger.deleted"
    with pytest.raises(ApiError) as gone:
        await wiring.service.get_trigger(ctx, hook.id)
    assert gone.value.code == "trigger.not_found"


# --- rotation ----------------------------------------------------------------------------------


def endpoint_secret(su: psycopg.Connection, trigger: uuid.UUID) -> tuple[Any, ...]:
    found = su.execute(
        "SELECT id, secret_id FROM m11_triggers.webhook_endpoints WHERE trigger_id = %s",
        (trigger,),
    ).fetchone()
    assert found is not None
    return tuple(found)


async def test_rotation_stores_a_new_secret_then_retires_the_old(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, first = await wiring.service.create_trigger(ctx, webhook())
    assert first is not None
    tid = trigger_uuid(hook.id)
    (old_handle,) = wiring.vault.secrets
    second = await wiring.service.rotate_webhook_secret(ctx, hook.id)
    old, new = first.secret.get_secret_value(), second.secret.get_secret_value()
    assert old != new
    endpoint, handle = endpoint_secret(wiring.su, tid)
    # The row names the new secret, which verifies with the new value, bound to this endpoint;
    # the old one is gone from M3, so nothing verifies with the old value.
    assert handle != old_handle and wiring.vault.verifies(handle, new)
    assert wiring.vault.secrets[handle].bound_ref == str(endpoint)
    assert wiring.vault.secrets[handle].purpose == "webhook_signing"
    assert wiring.vault.deleted == [old_handle] and list(wiring.vault.secrets) == [handle]
    kept = row_text(wiring.su, tid)
    assert new not in kept and old not in kept
    assert ("trigger.secret.rotated", {"trigger_id": hook.id}) in events(wiring.su, tid)


async def test_a_rotation_whose_commit_fails_keeps_the_old_secret_working(
    wiring: Wiring,
) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, first = await wiring.service.create_trigger(ctx, webhook())
    assert first is not None
    tid = trigger_uuid(hook.id)
    _, old_handle = endpoint_secret(wiring.su, tid)
    # A deferred constraint trigger fails this endpoint's update at COMMIT, after M3 has
    # stored the new secret: the case a reorder has to survive.
    wiring.su.execute(
        "CREATE FUNCTION m11_triggers.planted_commit_failure() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted commit failure'; END $$"
    )
    try:
        wiring.su.execute(
            "CREATE CONSTRAINT TRIGGER planted_commit_failure AFTER UPDATE "
            "ON m11_triggers.webhook_endpoints DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
            f"WHEN (NEW.trigger_id = '{tid}') "
            "EXECUTE FUNCTION m11_triggers.planted_commit_failure()"
        )
        with pytest.raises(Exception, match="planted commit failure"):
            await wiring.service.rotate_webhook_secret(ctx, hook.id)
    finally:
        wiring.su.execute(
            "DROP TRIGGER IF EXISTS planted_commit_failure ON m11_triggers.webhook_endpoints"
        )
        wiring.su.execute("DROP FUNCTION m11_triggers.planted_commit_failure()")
    # The row still names the old secret, and it still verifies with the value issued at
    # creation; the new secret was taken back out of M3.
    assert endpoint_secret(wiring.su, tid)[1] == old_handle
    assert wiring.vault.verifies(old_handle, first.secret.get_secret_value())
    assert list(wiring.vault.secrets) == [old_handle]
    assert len(wiring.vault.deleted) == 1 and wiring.vault.deleted[0] != old_handle
    assert "trigger.secret.rotated" not in [t for t, _ in events(wiring.su, tid)]


async def test_header_key_rotation_replaces_the_hash(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, first = await wiring.service.create_trigger(ctx, webhook("header_key"))
    assert first is not None
    second = await wiring.service.rotate_webhook_secret(ctx, hook.id)
    (key_hash,) = wiring.su.execute(
        "SELECT header_key_hash FROM m11_triggers.webhook_endpoints WHERE trigger_id = %s",
        (trigger_uuid(hook.id),),
    ).fetchone()
    assert key_hash == sha256(second.secret.get_secret_value())
    assert key_hash != sha256(first.secret.get_secret_value())


async def test_a_secretless_webhook_gets_its_first_secret_from_rotation(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    wiring.su.execute(
        "UPDATE m11_triggers.webhook_endpoints SET secret_id = NULL WHERE trigger_id = %s",
        (trigger_uuid(hook.id),),
    )
    wiring.vault.secrets.clear()
    issued = await wiring.service.rotate_webhook_secret(ctx, hook.id)
    ((handle, stored),) = wiring.vault.secrets.items()
    assert stored.value == issued.secret.get_secret_value()
    assert wiring.su.execute(
        "SELECT secret_id FROM m11_triggers.webhook_endpoints WHERE trigger_id = %s",
        (trigger_uuid(hook.id),),
    ).fetchone() == (handle,)


async def test_every_kind_of_node_trigger_names_its_workflow_step(wiring: Wiring) -> None:
    """OpenAgenticFramework#656: a published workflow's schedule or watcher trigger names the step
    it was made from in ``spec_view``, as a webhook does, in a read and in a list; one made from
    no step names none."""
    _, ctx = wiring.tenant_ctx()
    made, _ = await wiring.service.create_trigger(ctx, schedule())
    assert "source_node_id" not in made.spec_view
    plant_node(wiring.su, trigger_uuid(made.id), "hn_feed")
    got = await wiring.service.get_trigger(ctx, made.id)
    assert got.spec_view["source_node_id"] == "hn_feed"
    listed = await wiring.service.list_triggers(ctx, TriggerFilter(), PageParams())
    assert [t.spec_view.get("source_node_id") for t in listed.items if t.id == made.id] == [
        "hn_feed"
    ]


async def test_a_webhook_view_says_whether_it_has_a_secret_and_never_shows_it(
    wiring: Wiring,
) -> None:
    """oaf-ui#129: the panel of a published workflow's webhook step must say whether the webhook
    can be called yet. A secretless webhook (as a workflow publish makes one) reads
    ``credential_set: false`` until its first rotation, then ``true``; the value is never shown."""
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    assert hook.spec_view["credential_set"] is True
    wiring.su.execute(
        "UPDATE m11_triggers.webhook_endpoints SET secret_id = NULL WHERE trigger_id = %s",
        (trigger_uuid(hook.id),),
    )
    wiring.vault.secrets.clear()
    listed = await wiring.service.list_triggers(ctx, TriggerFilter(), PageParams())
    assert [t.spec_view["credential_set"] for t in listed.items if t.id == hook.id] == [False]
    assert (await wiring.service.get_trigger(ctx, hook.id)).spec_view["credential_set"] is False
    issued = await wiring.service.rotate_webhook_secret(ctx, hook.id)
    got = await wiring.service.get_trigger(ctx, hook.id)
    assert got.spec_view["credential_set"] is True
    assert issued.secret.get_secret_value() not in got.model_dump_json()
    keyed, _ = await wiring.service.create_trigger(ctx, webhook("header_key"))
    assert keyed.spec_view["credential_set"] is True


async def test_rotation_needs_the_target_as_well_as_edit(wiring: Wiring) -> None:
    """A caller who may edit the trigger but not start its target gets no secret to fire it."""
    _, ctx = wiring.tenant_ctx()
    for auth_mode in ("signature", "header_key"):
        hook, first = await wiring.service.create_trigger(ctx, webhook(auth_mode))
        assert first is not None
        before = row_text(wiring.su, trigger_uuid(hook.id))
        wiring.identity.refuse.add("run.start_diagnostic")
        with pytest.raises(ApiError) as refused:
            await wiring.service.rotate_webhook_secret(ctx, hook.id)
        assert refused.value.code == "auth.forbidden"
        assert "trigger.edit" in {a for _, a, _ in wiring.identity.calls}
        wiring.identity.refuse.clear()
        # Nothing was issued or stored: the endpoint and M3 still hold the first secret.
        assert row_text(wiring.su, trigger_uuid(hook.id)) == before
    assert wiring.vault.replaced == []
    assert all(s.value != "" for s in wiring.vault.secrets.values())


async def test_only_a_webhook_has_a_secret_to_rotate(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    timed, _ = await wiring.service.create_trigger(ctx, schedule())
    with pytest.raises(ApiError) as refused:
        await wiring.service.rotate_webhook_secret(ctx, timed.id)
    assert refused.value.code == "trigger.no_secret"


# --- the test button ---------------------------------------------------------------------------


def firing_row(su: psycopg.Connection, trigger: uuid.UUID) -> tuple[Any, ...]:
    found = su.execute(
        "SELECT id, run_id, source, firing_key, outcome, payload, limit_hit "
        "FROM m11_triggers.trigger_firings WHERE trigger_id = %s",
        (trigger,),
    ).fetchall()
    assert len(found) == 1
    return tuple(found[0])


def firing_credentials_live(su: psycopg.Connection, firing: uuid.UUID) -> list[bool]:
    return [
        live
        for (live,) in su.execute(
            "SELECT NOT revoked AND expires_at > now() FROM oaf.credentials "
            "WHERE bound_source_id = %s",
            (firing,),
        )
    ]


async def test_test_button_starts_through_the_firings_own_credential(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook(max_running=4))
    tid = trigger_uuid(hook.id)
    run_id = await wiring.service.fire_test(ctx, hook.id, {"hello": "world"})

    (start,) = wiring.orchestrator.starts
    # A live job credential of the trigger's tenant, bound to this firing, never the caller's.
    assert start.credential_live
    assert start.ctx.credential == "job" and start.ctx.tenant_id == ctx.tenant_id
    assert start.ctx.credential_hash.get_secret_value() != ctx.credential_hash.get_secret_value()
    assert (start.trigger_id, start.run_id, start.input) == (hook.id, run_id, {"hello": "world"})
    assert start.limits.max_running == 4
    firing, run_uuid, source, key, outcome, payload, _ = firing_row(wiring.su, tid)
    assert run_id == "run_" + run_uuid.hex  # the pre-allocated id
    assert (source, outcome, payload) == ("test", "started", None)
    assert start.firing_key == f"test:{key}"
    # Revoked once the answer is known.
    assert firing_credentials_live(wiring.su, firing) == [False]
    fired = [p for t, p in events(wiring.su, tid) if t == "trigger.trigger.fired"]
    assert fired == [{"trigger_id": hook.id, "firing_key": start.firing_key, "run_id": run_id}]

    history = await wiring.service.list_trigger_firings(ctx, hook.id, PageParams())
    (shown,) = history.items
    assert (shown.run_id, shown.outcome) == (run_id, "started")
    assert "hello" not in history.model_dump_json()


async def test_test_button_starts_the_target_the_trigger_pins(wiring: Wiring) -> None:
    """oaf-kernel#216: the start names the row's pin, read when it fires, and M9 (here its
    stand-in, which refuses any other target) starts exactly that."""
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    repin(wiring.su, trigger_uuid(hook.id), AGENT_PIN)
    await wiring.service.fire_test(ctx, hook.id, {})
    (start,) = wiring.orchestrator.starts
    assert start.target == AGENT_PIN


async def test_test_button_starts_at_the_trigger_rows_node(wiring: Wiring) -> None:
    """oaf-orchestrator#104: the test button's start names the row's ``source_node_id``."""
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    plant_node(wiring.su, trigger_uuid(hook.id), "hook")
    await wiring.service.fire_test(ctx, hook.id, {})
    (start,) = wiring.orchestrator.starts
    assert start.source_node_id == "hook"


async def test_test_button_on_a_stopped_trigger_still_starts_one_run(wiring: Wiring) -> None:
    """OpenAgenticFramework#656: Run now on a trigger a person stopped starts the run once."""
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    await wiring.service.set_trigger_enabled(ctx, hook.id, False)
    await wiring.service.fire_test(ctx, hook.id, {})
    assert len(wiring.orchestrator.starts) == 1


async def test_test_button_on_a_suspended_trigger_starts_nothing(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    wiring.su.execute(
        "UPDATE m11_triggers.triggers SET enabled = false, disabled_by_suspension = true "
        "WHERE id = %s",
        (trigger_uuid(hook.id),),
    )
    with pytest.raises(ApiError) as refused:
        await wiring.service.fire_test(ctx, hook.id, {})
    assert refused.value.code == "trigger.disabled"
    assert wiring.orchestrator.starts == []
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.trigger_firings WHERE trigger_id = %s",
        (trigger_uuid(hook.id),),
    ).fetchone() == (0,)


async def test_test_button_over_max_running_is_recorded_limited(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    wiring.orchestrator.refuse_with = "run.trigger_limit_reached"
    with pytest.raises(ApiError) as refused:
        await wiring.service.fire_test(ctx, hook.id, {"a": 1})
    assert refused.value.code == "run.trigger_limit_reached"
    firing, _, _, _, outcome, payload, limit = firing_row(wiring.su, trigger_uuid(hook.id))
    assert (outcome, payload, limit) == ("limited", None, "max_running")
    assert firing_credentials_live(wiring.su, firing) == [False]


@pytest.mark.usefixtures("run_committed")
@pytest.mark.parametrize("fails", ["_RECORD_STARTED", "_REVOKE_OWN"])
async def test_a_failed_record_or_revoke_still_leaves_no_live_firing_credential(
    wiring: Wiring, monkeypatch: pytest.MonkeyPatch, fails: str
) -> None:
    """The run started; recording it (or revoking under the firing's credential) then fails.
    The credential must still die before the answer, and the outcome comes from A100."""
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    tid = trigger_uuid(hook.id)
    monkeypatch.setattr(admin_service, fails, text("SELECT 1/0"))
    original = wiring.orchestrator.start_triggered_run

    async def commits(*args: Any) -> Any:
        answer = await original(*args)
        commit_run(wiring.su, firing_row(wiring.su, tid)[1])
        return answer

    wiring.orchestrator.start_triggered_run = commits  # type: ignore[method-assign]
    run_id = await wiring.service.fire_test(ctx, hook.id, {})
    firing, run_uuid, _, _, outcome, _, _ = firing_row(wiring.su, tid)
    assert (run_id, outcome) == ("run_" + run_uuid.hex, "started")
    assert firing_credentials_live(wiring.su, firing) == [False]


@pytest.mark.usefixtures("run_committed")
async def test_a_failed_limited_record_still_revokes_and_answers_the_limit(
    wiring: Wiring, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    monkeypatch.setattr(admin_service, "_RECORD_LIMITED", text("SELECT 1/0"))
    wiring.orchestrator.refuse_with = "run.trigger_limit_reached"
    with pytest.raises(ApiError) as refused:
        await wiring.service.fire_test(ctx, hook.id, {})
    assert refused.value.code == "run.trigger_limit_reached"
    firing, _, _, _, outcome, payload, _ = firing_row(wiring.su, trigger_uuid(hook.id))
    assert (outcome, payload) == ("abandoned", None)  # A100: no run committed
    assert firing_credentials_live(wiring.su, firing) == [False]


@pytest.mark.usefixtures("run_committed")
async def test_test_button_with_a_lost_answer_asks_whether_the_run_committed(
    wiring: Wiring,
) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    tid = trigger_uuid(hook.id)
    wiring.orchestrator.lose_answer = True
    with pytest.raises(ApiError) as refused:
        await wiring.service.fire_test(ctx, hook.id, {})
    assert refused.value.code == "platform.unavailable"
    firing, run_uuid, _, _, outcome, _, _ = firing_row(wiring.su, tid)
    assert outcome == "abandoned"
    assert firing_credentials_live(wiring.su, firing) == [False]

    # The same, but M9 did commit before its answer was lost: the run id, never a 503.
    other, _ = await wiring.service.create_trigger(ctx, webhook())
    original = wiring.orchestrator.start_triggered_run

    async def commits_then_loses(*args: Any) -> Any:
        found = wiring.su.execute(
            "SELECT run_id FROM m11_triggers.trigger_firings WHERE trigger_id = %s",
            (trigger_uuid(other.id),),
        ).fetchone()
        commit_run(wiring.su, found[0])
        return await original(*args)

    wiring.orchestrator.start_triggered_run = commits_then_loses  # type: ignore[method-assign]
    run_id = await wiring.service.fire_test(ctx, other.id, {})
    firing, run_uuid, _, _, outcome, _, _ = firing_row(wiring.su, trigger_uuid(other.id))
    assert (run_id, outcome) == ("run_" + run_uuid.hex, "started")
    assert firing_credentials_live(wiring.su, firing) == [False]


# --- listing -----------------------------------------------------------------------------------


async def test_list_pages_and_filters_within_the_tenant(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    made = [(await wiring.service.create_trigger(ctx, webhook("header_key")))[0] for _ in range(3)]
    timed, _ = await wiring.service.create_trigger(ctx, schedule())
    first = await wiring.service.list_triggers(ctx, TriggerFilter(), PageParams(limit=2))
    assert len(first.items) == 2 and first.next_cursor is not None
    rest = await wiring.service.list_triggers(
        ctx, TriggerFilter(), PageParams(limit=2, cursor=first.next_cursor)
    )
    seen = [t.id for t in first.items + rest.items]
    assert sorted(seen) == sorted([t.id for t in made] + [timed.id]) and rest.next_cursor is None
    only = await wiring.service.list_triggers(ctx, TriggerFilter(kind="schedule"), PageParams())
    assert [t.id for t in only.items] == [timed.id]
    # Another tenant's cursor names nothing here.
    _, stranger = wiring.tenant_ctx()
    with pytest.raises(ApiError) as refused:
        await wiring.service.list_triggers(
            stranger, TriggerFilter(), PageParams(cursor=first.next_cursor)
        )
    assert refused.value.code == "request.bad_cursor"


# --- audit after the commit (P2-G10) ----------------------------------------------------------


async def test_audit_is_written_after_commit_and_retried_with_one_key(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    wiring.audit.fail_times = 2
    hook, issued = await wiring.service.create_trigger(ctx, webhook())
    assert issued is not None
    ((entry, key),) = wiring.audit.entries
    assert wiring.audit.attempts == [key, key, key]
    assert (entry.action, entry.target_id, entry.actor) == ("trigger.created", hook.id, ctx.actor)
    assert issued.secret.get_secret_value() not in entry.model_dump_json()


async def test_a_failing_audit_never_undoes_the_change(
    wiring: Wiring, caplog: pytest.LogCaptureFixture
) -> None:
    _, ctx = wiring.tenant_ctx()
    wiring.audit.fail_times = 99
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    assert len(wiring.audit.attempts) == 3 and wiring.audit.entries == []
    assert "oaf.audit.write_failed" in caplog.text
    assert (await wiring.service.get_trigger(ctx, hook.id)).id == hook.id


# --- "Run now" without an input (OpenAgenticFramework#614) ---------------------------------------


class _FeedEgress:
    """M10 answering one feed: the sample's fetch, recorded."""

    def __init__(self) -> None:
        self.calls: list[Any] = []

    async def proxy_fetch(self, ctx: Any, request: Any) -> Any:
        import base64

        from oaf_kernel.contracts.m10_runner import OutboundResponse

        self.calls.append((ctx.credential, request.url, request.route_kind))
        body = b"<rss><channel><item><guid>g-1</guid><title>Newest</title></item></channel></rss>"
        return OutboundResponse(status=200, headers={}, body=base64.b64encode(body))


async def test_run_now_on_a_webhook_without_input_is_input_required(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    hook, _ = await wiring.service.create_trigger(ctx, webhook())
    with pytest.raises(ApiError) as refused:
        await wiring.service.fire_test(ctx, hook.id, None)
    assert (refused.value.code, refused.value.status) == ("trigger.input_required", 422)
    assert wiring.orchestrator.starts == []
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.trigger_firings WHERE trigger_id = %s",
        (trigger_uuid(hook.id),),
    ).fetchone() == (0,)


async def test_run_now_on_a_schedule_fires_the_current_slot(wiring: Wiring) -> None:
    _, ctx = wiring.tenant_ctx()
    nightly, _ = await wiring.service.create_trigger(ctx, schedule())
    await wiring.service.fire_test(ctx, nightly.id, None)
    (start,) = wiring.orchestrator.starts
    assert start.firing_key.startswith("test:")
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z", start.input["slot"]), start.input


async def test_run_now_on_a_feed_fires_its_newest_item_once_and_marks_nothing_seen(
    wiring: Wiring,
) -> None:
    egress = _FeedEgress()
    wiring.service._egress = egress  # noqa: SLF001 - the one seam this test needs
    _, ctx = wiring.tenant_ctx()
    feed, _ = await wiring.service.create_trigger(
        ctx,
        TriggerCreate(
            target=DIAGNOSTIC, watcher=WatcherSpec(source="rss", url="https://feeds.example.com/x")
        ),
    )
    await wiring.service.fire_test(ctx, feed.id, None)
    # One fetch, under the person who pressed it, on the watcher route.
    assert egress.calls == [("session", "https://feeds.example.com/x", "watcher")]
    (start,) = wiring.orchestrator.starts
    assert start.input["item"]["title"] == "Newest"
    assert start.firing_key.startswith("test:")
    assert wiring.su.execute(
        "SELECT count(*) FROM m11_triggers.watcher_seen WHERE trigger_id = %s",
        (trigger_uuid(feed.id),),
    ).fetchone() == (0,)
