# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The email intake job (contract M11 section 2, the firing sequences: *Email*; P4S-29).

``oaf.enqueue_email_intake`` (A17, migration ``0011``) wrote one firing (the raw message as its
payload) and one ``email_firing`` job per accepted recipient. This loop takes each job through
``oaf.dequeue_firing_job('email_firing')``, which hands it a ``job`` credential **bound to that
job** (scope: the trigger and ``email:<firing key>``), and under that credential alone:

1. reads the firing, its trigger and the address's sender allowlist;
2. **checks the allowlist** against the envelope sender, as the list stands now: a sender it does
   not name is dropped, recorded ``refused`` with
   ``{"refused": "inbound_email.sender_not_allowed"}`` on the firing, and nothing is stored or
   started (the listener refused such a sender already; this is the list changed since, or a
   second line);
3. parses the message and **stores each attachment** with M18's intake ``store_file`` (owner kind
   ``trigger``, the binding's own trigger), keyed by firing and position so a retry stores nothing
   twice. A body too large to travel in the run input (``BODY_INLINE_MAX`` bytes) is stored
   the same way and the input carries its first part;
4. **starts the run** with ``M09.start_triggered_run`` and the pre-allocated run id, input
   ``{message_id, from, to, subject, text, html?, attachments: [FileRef]}``
   (``InboundEmailRunInput``);
   M9 marks every triggered start's input untrusted itself;
5. records the outcome on the firing (clearing the payload) with its event, and finishes the job
   (``oaf.finish_firing_job``), which revokes the credential.

Outcomes and retries are the schedule loop's (``schedules.loop``): started, ``limited`` at
``max_running``, ``abandoned`` when the trigger was turned off since, ``refused`` for a sender; any
other failure sends the job back with a back-off, and after ten attempts it is cancelled. **Every
field of the message is untrusted outside text**: nothing here logs a header, an address or a
body, and the parser is the standard library's, which never runs anything it reads.

**One object per firing**: a job's tenant, credential and message live in ``_take_and_fire``'s
locals and are dropped when it returns (ADR 0014, open bug class).
"""

import asyncio
import base64
import email
import email.policy
import hashlib
import json
import logging
import signal
import uuid
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m09_orchestrator import TriggerLimits
from oaf_kernel.contracts.m11_triggers import InboundEmailRunInput, TriggerTarget
from oaf_kernel.contracts.m18_files import FileRef
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_triggers.ports import IntakeFiles, Orchestrator
from oaf_triggers.refusals import log_start_refused, owner_of

__all__ = [
    "BODY_INLINE_MAX",
    "DEFAULT_POLL_S",
    "EMAIL_KEY_PREFIX",
    "Attachment",
    "IntakeLoop",
    "Parsed",
    "parse_message",
    "serve",
]

logger = logging.getLogger("oaf_triggers.email")

#: The key M9 sees for an email firing: ``email:<firing key>`` (A17).
EMAIL_KEY_PREFIX = "email:"
#: How often the loop looks for intake jobs when nothing woke it.
DEFAULT_POLL_S = 5.0
#: The UTF-8 bytes of ``text`` or ``html`` carried inline. M9's start takes a body of at most
#: 1 MiB, and JSON escaping can grow a body sixfold; a longer body is stored as a file and the
#: input carries its first ``BODY_INLINE_MAX`` bytes.
BODY_INLINE_MAX = 64 * 1024
#: The subject's length in the input (RFC 5322's line limit).
SUBJECT_MAX = 998
#: The ``FileMeta`` name bound (M18 ``StoreIntakeFile.name``).
NAME_MAX = 255

SENDER_NOT_ALLOWED = "inbound_email.sender_not_allowed"

_TAKE = text(
    "SELECT job_id, job_tenant_id, trigger_id, firing_key, credential "
    "FROM oaf.dequeue_firing_job('email_firing')"
)
_FIRING = text(
    "SELECT id, run_id, outcome, payload FROM m11_triggers.trigger_firings "
    "WHERE trigger_id = :trigger AND source = 'email' AND firing_key = :key"
)
_TRIGGER = text(
    "SELECT enabled, disabled_by_suspension, max_running, max_starts_per_minute, "
    "target_kind, target_id, target_version, source_node_id, created_by_kind, created_by_id "
    "FROM m11_triggers.triggers WHERE id = :trigger"
)
_ALLOWLIST = text(
    "SELECT sender_allowlist FROM m11_triggers.email_addresses WHERE trigger_id = :trigger"
)
_RECORD = text(
    "UPDATE m11_triggers.trigger_firings SET outcome = :outcome, limit_hit = :limit_hit, "
    "payload = NULL, response = CAST(:response AS jsonb), updated_at = now() "
    "WHERE id = :firing AND outcome = 'pending'"
)
_EVENT = text(
    "INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload) "
    "VALUES (:tenant, :trigger, :type, CAST(:payload AS jsonb))"
)
_FINISH = text("SELECT oaf.finish_firing_job(:job, :ok)")


@dataclass(frozen=True)
class Attachment:
    name: str
    content_type: str
    data: bytes = field(repr=False)


@dataclass(frozen=True)
class Parsed:
    """What the run input is built from. Every field is untrusted outside text."""

    subject: str
    text: str
    html: str | None
    message_id: str | None
    attachments: list[Attachment]


def _header(message: EmailMessage, name: str) -> str:
    try:
        value = message.get(name)
    except Exception:  # noqa: BLE001 - a header the parser cannot read is an empty one
        return ""
    return "" if value is None else str(value)


def _body(message: EmailMessage, kind: str) -> str | None:
    try:
        part = message.get_body(preferencelist=(kind,))
        if part is None:
            return None
        content = part.get_content()
    except Exception:  # noqa: BLE001 - an undecodable body part is an absent one
        return None
    return content if isinstance(content, str) else None


def parse_message(raw: bytes) -> Parsed:
    """The message's subject, plain and HTML bodies, ``Message-ID`` and attachments.

    Lenient by design: a header or part the parser cannot read is empty, never an error, so a
    malformed message still starts its run with what could be read. Attachments are every part
    ``iter_attachments`` yields, nested messages included, with their declared name and type
    (metadata only: M18 never trusts either).
    """
    message = email.message_from_bytes(raw, policy=email.policy.default)
    assert isinstance(message, EmailMessage)
    found: list[Attachment] = []
    try:
        parts = list(message.iter_attachments())
    except Exception:  # noqa: BLE001 - a part tree the parser cannot walk has no attachments
        parts = []
    for index, part in enumerate(parts, start=1):
        try:
            data = part.get_payload(decode=True)
            if data is None:
                inner = part.get_payload()
                data = inner.as_bytes() if isinstance(inner, EmailMessage) else b""
                if isinstance(inner, list):
                    data = b"".join(m.as_bytes() for m in inner if isinstance(m, EmailMessage))
            name = part.get_filename() or f"attachment-{index}"
            content_type = part.get_content_type() or "application/octet-stream"
        except Exception:  # noqa: BLE001 - an unreadable part is skipped, the rest are kept
            continue
        found.append(
            Attachment(
                name=name.strip()[:NAME_MAX] or f"attachment-{index}",
                content_type=content_type[:NAME_MAX],
                data=bytes(data) if isinstance(data, (bytes, bytearray)) else b"",
            )
        )
    message_id = _header(message, "Message-ID").strip() or None
    return Parsed(
        subject=_header(message, "Subject")[:SUBJECT_MAX],
        text=_body(message, "plain") or "",
        html=_body(message, "html"),
        message_id=message_id,
        attachments=found,
    )


@dataclass
class _Job:
    """One intake job's state, from the dequeue to the finish; dropped with the call."""

    id: uuid.UUID
    tenant: uuid.UUID
    trigger: uuid.UUID
    m9_key: str
    row_key: str
    ctx: TenantContext = field(repr=False)


def _head(body: str) -> str:
    """The body's first ``BODY_INLINE_MAX`` bytes, cut on a character boundary."""
    return body.encode()[:BODY_INLINE_MAX].decode("utf-8", "ignore")


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _context(row: Any, request_id: str) -> TenantContext:
    """The job's own credential as a context: its tenant and its bearer's hash, not the bearer."""
    return TenantContext(
        tenant_id=from_uuid(row.job_tenant_id, "ten"),
        actor=Actor(kind="job", id=from_uuid(row.job_id, "job")),
        credential="job",
        credential_hash=SecretStr(hashlib.sha256(str(row.credential).encode()).hexdigest()),
        source="system",
        request_id=request_id,
    )


def _job(row: Any, request_id: str) -> _Job:
    m9_key = str(row.firing_key)
    if not m9_key.startswith(EMAIL_KEY_PREFIX):
        # A169 writes this key from A17 alone; any other shape is a defect, not a message.
        raise RuntimeError("an email firing job without an email key")
    return _Job(
        id=row.job_id,
        tenant=row.job_tenant_id,
        trigger=row.trigger_id,
        m9_key=m9_key,
        row_key=m9_key.removeprefix(EMAIL_KEY_PREFIX),
        ctx=_context(row, request_id),
    )


#: (firing id, (outcome, limit), run id, response) -- what ``_finish`` records.
_Decision = tuple[
    uuid.UUID | None, tuple[str, str | None] | None, str | None, dict[str, Any] | None
]


class IntakeLoop:
    """Each email firing job under its own bound credential."""

    def __init__(
        self,
        *,
        worker_engine: AsyncEngine,
        orchestrator: Orchestrator,
        files: IntakeFiles,
        batch: int = 20,
    ) -> None:
        # ``oaf_triggers_worker``: the dequeue and finish, and under a job's credential the reads
        # of the firing, its trigger and its allowlist, and the outcome (0007, 0011).
        self._worker = worker_engine
        self._orchestrator = orchestrator
        self._files = files
        self._batch = batch

    async def tick(self, request_id: str = "email-intake") -> tuple[int, int]:
        """Take up to ``batch`` jobs: (finished, sent back)."""
        finished = retried = 0
        for _ in range(self._batch):
            try:
                outcome = await self._take_and_fire(request_id)
            except Exception as exc:  # noqa: BLE001 - sent back by _take_and_fire's finally
                logger.warning("email intake failed: %s", type(exc).__name__)
                retried += 1
                continue
            if outcome is None:
                break
            if outcome:
                finished += 1
            else:
                retried += 1
        return finished, retried

    async def _take_and_fire(self, request_id: str) -> bool | None:
        """Take one job: ``None`` when the queue is empty, True once finished, False when it went
        back. From the dequeue's commit on, anything but a committed finish sends the job back,
        which revokes its credential (the schedule loop's rule)."""
        row: Any = None
        job: _Job | None = None
        finished = False
        try:
            async with no_tenant_transaction(self._worker) as conn:
                row = (await conn.execute(_TAKE)).one_or_none()
            if row is None:
                return None
            job = _job(row, request_id)
            decided = await self._decide(job)
            if decided is not None:
                finished = await self._finish(job, *decided)
        finally:
            if row is not None and not finished:
                await self._send_back(
                    job.ctx if job is not None else _context(row, request_id), row.job_id
                )
        return finished

    async def _decide(self, job: _Job) -> _Decision | None:
        """The outcome to record, or ``None`` when the job must go back to the queue."""
        trigger_id = from_uuid(job.trigger, "trg")
        async with scoped_transaction(self._worker, job.ctx) as conn:
            firing = (
                await conn.execute(_FIRING, {"trigger": job.trigger, "key": job.row_key})
            ).one_or_none()
            trigger = (await conn.execute(_TRIGGER, {"trigger": job.trigger})).one_or_none()
            address = (await conn.execute(_ALLOWLIST, {"trigger": job.trigger})).one_or_none()
        if firing is None or firing.outcome != "pending":
            return None, None, None, None  # decided by an earlier attempt: finish, start nothing
        if (
            trigger is None
            or not trigger.enabled
            or trigger.disabled_by_suspension
            # No address row this credential can read is no allowlist it can check: a check that
            # cannot see must not pass, so nothing starts (the address goes with its trigger).
            or address is None
        ):
            return firing.id, ("abandoned", None), None, None
        payload = dict(firing.payload or {})
        sender = str(payload.get("sender") or "")
        allowlist = address.sender_allowlist
        if allowlist is not None and sender.lower() not in set(allowlist):
            return firing.id, ("refused", None), None, {"refused": SENDER_NOT_ALLOWED}
        raw = base64.b64decode(str(payload.get("message") or ""))
        parsed = parse_message(raw)
        refs = await self._store(job, trigger_id, firing.id, parsed)
        text_body, html_body = parsed.text, parsed.html
        if len(text_body.encode()) > BODY_INLINE_MAX:
            refs.append(await self._store_body(job, trigger_id, firing.id, "text", text_body))
            text_body = _head(text_body)
        if html_body is not None and len(html_body.encode()) > BODY_INLINE_MAX:
            refs.append(await self._store_body(job, trigger_id, firing.id, "html", html_body))
            html_body = _head(html_body)
        run_input = InboundEmailRunInput(
            message_id=parsed.message_id or job.row_key,
            from_=sender,
            to=str(payload.get("to") or ""),
            subject=parsed.subject,
            text=text_body,
            html=html_body,
            attachments=refs,
        ).model_dump(mode="json", by_alias=True)
        limits = TriggerLimits(
            max_running=trigger.max_running, max_starts_per_minute=trigger.max_starts_per_minute
        )
        run_id = from_uuid(firing.run_id, "run")
        target = TriggerTarget(
            kind=trigger.target_kind, id=trigger.target_id, version=trigger.target_version
        )
        try:
            await self._orchestrator.start_triggered_run(
                job.ctx,
                trigger_id,
                job.m9_key,
                run_input,
                limits,
                run_id,
                target,
                trigger.source_node_id,
            )
        except ApiError as exc:
            if exc.code == "run.trigger_limit_reached":
                return firing.id, ("limited", "max_running"), None, None
            log_start_refused(logger, "email", trigger_id, job.ctx, owner_of(trigger), exc)
            return None  # the same key retries the same run
        return firing.id, ("started", None), run_id, None

    async def _store(
        self, job: _Job, trigger_id: str, firing: uuid.UUID, parsed: Parsed
    ) -> list[FileRef]:
        refs: list[FileRef] = []
        for index, attachment in enumerate(parsed.attachments):
            meta = await self._files.store_intake_file(
                job.ctx,
                trigger_id,
                attachment.name,
                attachment.content_type,
                attachment.data,
                f"m11.intake.{firing.hex}.{index}",
            )
            refs.append(
                FileRef(
                    file_id=meta.id,
                    name=meta.name,
                    content_type=meta.content_type,
                    size=meta.size,
                )
            )
        return refs

    async def _store_body(
        self, job: _Job, trigger_id: str, firing: uuid.UUID, kind: str, body: str
    ) -> FileRef:
        name, content_type = (
            ("message.txt", "text/plain") if kind == "text" else ("message.html", "text/html")
        )
        meta = await self._files.store_intake_file(
            job.ctx,
            trigger_id,
            name,
            content_type,
            body.encode(),
            f"m11.intake.{firing.hex}.{kind}",
        )
        return FileRef(
            file_id=meta.id, name=meta.name, content_type=meta.content_type, size=meta.size
        )

    async def _finish(
        self,
        job: _Job,
        firing: uuid.UUID | None,
        outcome: tuple[str, str | None] | None,
        run_id: str | None,
        response: dict[str, Any] | None,
    ) -> bool:
        """The outcome, its event and the finish, in one transaction under the job's credential."""
        try:
            async with scoped_transaction(self._worker, job.ctx) as conn:
                if firing is not None and outcome is not None:
                    await self._record(conn, job, firing, outcome, run_id, response)
                await conn.execute(_FINISH, {"job": job.id, "ok": True})
        except Exception as exc:  # noqa: BLE001 - the caller's finally sends it back
            logger.warning("email firing not finished: %s", type(exc).__name__)
            return False
        return True

    async def _record(
        self,
        conn: AsyncConnection,
        job: _Job,
        firing: uuid.UUID,
        outcome: tuple[str, str | None],
        run_id: str | None,
        response: dict[str, Any] | None,
    ) -> None:
        state, limit = outcome
        written = await conn.execute(
            _RECORD,
            {
                "firing": firing,
                "outcome": state,
                "limit_hit": limit,
                "response": None if response is None else _json(response),
            },
        )
        if written.rowcount != 1:
            return  # decided meanwhile; its event was written then
        event: tuple[str, dict[str, Any]] | None = None
        if state == "started":
            event = ("trigger.trigger.fired", {"firing_key": job.row_key, "run_id": run_id})
        elif state == "limited":
            event = ("trigger.trigger.limited", {"firing_key": job.row_key, "limit": limit})
        if event is not None:
            await conn.execute(
                _EVENT,
                {
                    "tenant": job.tenant,
                    "trigger": job.trigger,
                    "type": event[0],
                    "payload": _json({"trigger_id": from_uuid(job.trigger, "trg"), **event[1]}),
                },
            )

    async def _send_back(self, ctx: TenantContext, job_id: uuid.UUID) -> None:
        """Back to the queue with a back-off; ``oaf.finish_firing_job`` revokes the credential."""
        for attempt in (1, 2):
            try:
                async with scoped_transaction(self._worker, ctx) as conn:
                    await conn.execute(_FINISH, {"job": job_id, "ok": False})
                return
            except Exception as exc:  # noqa: BLE001 - logged by type; the lease bounds it
                logger.warning(
                    "email firing not sent back (attempt %d): %s", attempt, type(exc).__name__
                )


async def serve(
    loop: IntakeLoop,
    poll_s: float,
    stopping: asyncio.Event | None = None,
    wake: asyncio.Event | None = None,
) -> None:
    """Tick until asked to stop: every ``poll_s``, and at once when the listener wakes it."""
    own = stopping is None
    stopping = stopping or asyncio.Event()
    wake = wake or asyncio.Event()
    if own:
        running = asyncio.get_running_loop()
        for name in (signal.SIGINT, signal.SIGTERM):
            running.add_signal_handler(name, stopping.set)
    while not stopping.is_set():
        wake.clear()
        try:
            await loop.tick()
        except Exception as exc:  # noqa: BLE001 - logged by type; the next pass tries again
            logger.error("email intake pass failed: %s", type(exc).__name__)
        waiters = {asyncio.ensure_future(stopping.wait()), asyncio.ensure_future(wake.wait())}
        try:
            await asyncio.wait(waiters, timeout=poll_s, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for waiter in waiters:
                waiter.cancel()
