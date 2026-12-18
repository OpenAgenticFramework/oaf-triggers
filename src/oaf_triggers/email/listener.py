# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The SMTP listener (contract M11 section 2 *Inbound email*, P4S-29): ``oaf-triggers smtp``.

It receives mail for ``<local part>@in.<mail domain>`` on port 2525 inside the container, under a
compose profile that is off by default. **It holds no credential and learns no tenant**: each step
is one definer call as the trigger service's firing login, which answers a word.

* **``MAIL FROM``** and the message size: ``SIZE`` over **25 MiB** is refused at once, and a
  message whose data passes 25 MiB is refused at the end of ``DATA`` (``552``), whole, before
  anything is stored.
* **``RCPT TO``**: ``550`` to every recipient while no mail domain is set; ``550`` for a host other
  than ``in.<mail domain>``; then ``oaf.resolve_email_address(local part, envelope sender)``:
  ``550`` alike for an unknown address, a turned-off trigger and a suspended tenant, so the answer
  says nothing about whether a tenant exists; ``550`` with ``inbound_email.sender_not_allowed``'s
  text for a sender the address's allowlist does not name. At most ``MAX_RECIPIENTS`` per message.
* **``DATA``**: for each accepted recipient, ``oaf.enqueue_email_intake(local part, sender, firing
  key, message)`` (A17), which stores the message on a new firing and writes its job. The firing
  key is the ``Message-ID`` header when it is a plain one, else ``sha256:`` and the digest of the
  whole message, so a re-delivered message is the same firing and starts no second run. Over the
  trigger's per-minute limit the answer is ``451`` (try later): the sending server retries the
  same message, and the recipients already queued answer ``duplicate`` then. Accepted mail wakes
  the intake loop at once; it also polls.

**Content is untrusted** (contract section 2): the listener reads only the ``Message-ID`` header,
with the lenient parser, and never logs an address, a header or a body; logs name exception types.

**And so is the envelope.** ``envelope.mail_from`` is whatever the connecting client typed after
``MAIL FROM``; this listener runs no ``AUTH`` and verifies no sending host. So the sender allowlist
**authorises a sender it does not authenticate**: it answers *is this address allowed to start this
trigger*, never *is this really that address*. Anyone who can open a connection here can name an
allowed sender.

What stands between that and a run is the address itself: ``admin.inbound_email.new_local_part``
draws it from ``secrets``, so the address is a secret as much as an address and an attacker needs
both halves. That is a second factor, not an authentication of the first, and it is spent the first
time the address is written down anywhere.

**So this listener must not be reachable from the open internet.** It belongs behind a relay that
enforces SPF, DKIM and DMARC for ``in.<mail domain>`` and passes on only what survives, or on a
network reachable only from that relay's hosts. Its compose profile being off by default means an
operator has to do something deliberate to expose it -- and nothing in the protocol below will stop
them once they have, which is why the boundary is written here rather than left to be inferred from
the allowlist's name. Adding ``AUTH``, or refusing a peer that is not the configured relay, is work
this listener does not do today.
"""

import asyncio
import hashlib
import logging
import re
from email.parser import BytesHeaderParser
from email.policy import compat32
from typing import Any

from aiosmtpd.smtp import SMTP, Envelope, Session
from oaf_kernel.contracts.m11_triggers import INBOUND_EMAIL_MAX_BYTES
from oaf_kernel.db import no_tenant_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

__all__ = [
    "MAX_RECIPIENTS",
    "IntakeHandler",
    "firing_key",
    "serve_smtp",
]

logger = logging.getLogger("oaf_triggers.email")

#: Recipients of one message this listener accepts; past it, ``452`` (RFC 5321 section 4.5.3.1.10).
MAX_RECIPIENTS = 10

_DOMAIN = text("SELECT mail_domain FROM m11_triggers.inbound_email_settings")
_RESOLVE = text("SELECT oaf.resolve_email_address(:local, :sender)")
_ENQUEUE = text("SELECT oaf.enqueue_email_intake(:local, :sender, :key, :message)")

#: A ``Message-ID`` taken as the firing key as it is: angle brackets around printable ASCII, no
#: space, at most 250 characters in all (A17's bound).
_PLAIN_MESSAGE_ID = re.compile(r"<[!-;=?-~]{1,248}>")

_UNAVAILABLE = "550 5.1.1 Mailbox unavailable"


#: ``inbound_email.sender_not_allowed`` (contract section 5), its English text: SMTP replies are
#: ASCII and carry no language negotiation.
_SENDER_REFUSED = (
    "550 5.7.1 inbound_email.sender_not_allowed: "
    "This address does not accept mail from this sender."
)


def firing_key(message: bytes) -> str:
    """The message's firing key: its ``Message-ID`` when plain, else the whole message's digest."""
    try:
        header = BytesHeaderParser(policy=compat32).parsebytes(message).get("Message-ID")
    except Exception:  # noqa: BLE001 - an unreadable header block is a message with no id
        header = None
    if isinstance(header, str):
        candidate = header.strip()
        if _PLAIN_MESSAGE_ID.fullmatch(candidate):
            return candidate
    return "sha256:" + hashlib.sha256(message).hexdigest()


class IntakeHandler:
    """The aiosmtpd handler: the ``RCPT`` and ``DATA`` steps, each one definer call."""

    def __init__(self, engine: AsyncEngine, wake: asyncio.Event | None = None) -> None:
        # ``oaf_triggers_worker``: the two definers and the read of the mail domain (0011).
        self._engine = engine
        self._wake = wake

    async def _domain(self) -> str | None:
        async with no_tenant_transaction(self._engine) as conn:
            found = (await conn.execute(_DOMAIN)).scalar_one_or_none()
        return None if found is None else str(found)

    async def handle_RCPT(  # noqa: N802 - aiosmtpd's hook name
        self,
        server: SMTP,
        session: Session,
        envelope: Envelope,
        address: str,
        rcpt_options: list[str],
    ) -> str:
        if len(envelope.rcpt_tos) >= MAX_RECIPIENTS:
            return "452 4.5.3 Too many recipients"
        try:
            domain = await self._domain()
            local, at, host = address.rpartition("@")
            if domain is None or not at or host.lower() != f"in.{domain}":
                return _UNAVAILABLE
            async with no_tenant_transaction(self._engine) as conn:
                status = (
                    await conn.execute(
                        _RESOLVE, {"local": local.lower(), "sender": envelope.mail_from or ""}
                    )
                ).scalar_one()
        except Exception as exc:  # noqa: BLE001 - logged by type; the sender retries later
            logger.warning("inbound email: recipient check failed: %s", type(exc).__name__)
            return "451 4.3.0 Try again later"
        if status == "accept":
            envelope.rcpt_tos.append(address)
            return "250 2.1.5 OK"
        if status == "sender_not_allowed":
            return _SENDER_REFUSED
        return _UNAVAILABLE

    async def handle_DATA(  # noqa: N802 - aiosmtpd's hook name
        self, server: SMTP, session: Session, envelope: Envelope
    ) -> str:
        raw = envelope.original_content
        if not isinstance(raw, bytes):
            raw = (raw or "").encode() if isinstance(raw, str) else b""
        if len(raw) > INBOUND_EMAIL_MAX_BYTES:
            return "552 5.3.4 Message too big"
        key = firing_key(raw)
        sender = envelope.mail_from or ""
        answers: list[str] = []
        try:
            for address in envelope.rcpt_tos:
                local = address.rpartition("@")[0].lower()
                async with no_tenant_transaction(self._engine) as conn:
                    answers.append(
                        str(
                            (
                                await conn.execute(
                                    _ENQUEUE,
                                    {"local": local, "sender": sender, "key": key, "message": raw},
                                )
                            ).scalar_one()
                        )
                    )
        except Exception as exc:  # noqa: BLE001 - logged by type; the sender retries later
            logger.warning("inbound email: intake failed: %s", type(exc).__name__)
            return "451 4.3.0 Try again later"
        if "queued" in answers and self._wake is not None:
            self._wake.set()
        if "limited" in answers:
            return "451 4.7.1 Try again later"
        if "queued" in answers or "duplicate" in answers:
            return "250 2.0.0 OK"
        return _UNAVAILABLE


def smtp_factory(handler: IntakeHandler, hostname: str | None = None) -> Any:
    """One SMTP protocol per connection, with the 25 MiB cap (``552`` past it)."""

    def build() -> SMTP:
        return SMTP(
            handler,
            data_size_limit=INBOUND_EMAIL_MAX_BYTES,
            enable_SMTPUTF8=True,
            decode_data=False,
            hostname=hostname,
            ident="oaf-triggers",
        )

    return build


async def serve_smtp(
    handler: IntakeHandler,
    host: str,
    port: int,
    stopping: asyncio.Event,
    hostname: str | None = None,
) -> None:
    """Listen until asked to stop."""
    server = await asyncio.get_running_loop().create_server(
        smtp_factory(handler, hostname), host=host, port=port
    )
    try:
        await stopping.wait()
    finally:
        server.close()
        await server.wait_closed()
