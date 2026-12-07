# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Inbound email's pure parts: the firing key, the parser, the address and allowlist rules, and the
552 at the SMTP layer (oaf-triggers#6, P4S-29). The database path is in ``tests/db``.
"""

import asyncio
import re
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY

import pytest
from aiosmtpd.smtp import SMTP, Envelope, Session
from oaf_kernel.contracts.m11_triggers import INBOUND_EMAIL_MAX_BYTES
from oaf_kernel.errors import ApiError

from oaf_triggers.admin.inbound_email import (
    new_local_part,
    normalise_allowlist,
    normalise_domain,
)
from oaf_triggers.email.intake import BODY_INLINE_MAX, _head, parse_message
from oaf_triggers.email.listener import IntakeHandler, firing_key, smtp_factory


def _message(message_id: str | None = "<id-1@example.org>", **extra: str) -> bytes:
    message = EmailMessage()
    message["From"] = "ana@example.org"
    message["Subject"] = extra.get("subject", "Hi")
    if message_id is not None:
        message["Message-ID"] = message_id
    message.set_content(extra.get("text", "body"))
    return message.as_bytes(policy=SMTP_POLICY)


def test_the_firing_key_is_a_plain_message_id_or_the_digest() -> None:
    assert firing_key(_message("<id-1@example.org>")) == "<id-1@example.org>"
    absent = _message(None)
    assert firing_key(absent) == firing_key(absent)
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", firing_key(absent))
    assert firing_key(absent) != firing_key(_message(None, text="other"))
    # Not plain: a space, no brackets, or longer than A17 takes -- the digest instead.
    for odd in ("<a b@x>", "id@x", "<" + "a" * 249 + ">"):
        assert firing_key(_message(odd)).startswith("sha256:"), odd
    assert len(firing_key(_message("<" + "a" * 248 + ">"))) == 250


def test_the_parser_reads_bodies_and_attachments_and_never_fails() -> None:
    message = EmailMessage()
    message["Subject"] = "Invoice"
    message["Message-ID"] = "<p@x>"
    message.set_content("plain text")
    message.add_alternative("<p>html</p>", subtype="html")
    message.add_attachment(b"PDF", maintype="application", subtype="pdf", filename="a.pdf")
    message.add_attachment(b"\x00\x01", maintype="application", subtype="octet-stream")
    parsed = parse_message(message.as_bytes(policy=SMTP_POLICY))
    assert (parsed.subject, parsed.text.strip(), parsed.message_id) == (
        "Invoice",
        "plain text",
        "<p@x>",
    )
    assert parsed.html is not None and "<p>html</p>" in parsed.html
    assert [(a.name, a.content_type, a.data) for a in parsed.attachments] == [
        ("a.pdf", "application/pdf", b"PDF"),
        ("attachment-2", "application/octet-stream", b"\x00\x01"),
    ]
    # Garbage is a message with nothing readable, not an error.
    junk = parse_message(b"\xff\xfe\x00not a message at all\r\n\r\n\xff")
    assert junk.attachments == [] and junk.html is None


def test_a_long_body_is_cut_on_a_character_boundary() -> None:
    body = "é" * BODY_INLINE_MAX
    head = _head(body)
    assert len(head.encode()) <= BODY_INLINE_MAX and body.startswith(head)


def test_the_local_part_is_20_base32_characters() -> None:
    parts = {new_local_part() for _ in range(64)}
    assert len(parts) == 64
    assert all(re.fullmatch(r"[a-z2-7]{20}", p) for p in parts)


def test_the_allowlist_is_lowercased_and_bounded() -> None:
    assert normalise_allowlist(None) is None
    assert normalise_allowlist([" A@Example.org", "a@example.org", "b@x.io"]) == [
        "a@example.org",
        "b@x.io",
    ]
    for bad in ([], ["no-at-sign"], ["two@@x"], ["a b@x"], [f"a{i}@x.io" for i in range(101)]):
        with pytest.raises(ValueError):
            normalise_allowlist(bad)


def test_the_mail_domain_is_a_host_name() -> None:
    assert normalise_domain(None) is None
    assert normalise_domain(" Example.COM. ") == "example.com"
    for bad in ("localhost", "a b.com", "-x.com", "x.c", "exa_mple.com", "x" * 250 + ".com"):
        with pytest.raises(ApiError) as refused:
            normalise_domain(bad)
        assert refused.value.code == "inbound_email.domain_invalid", bad


class _AcceptAll(IntakeHandler):
    """Accepts every recipient and records the DATA it is handed: only the size cap is tested."""

    def __init__(self) -> None:
        super().__init__(engine=None)  # type: ignore[arg-type]
        self.handed: list[int] = []

    async def handle_RCPT(  # noqa: N802
        self, server: SMTP, session: Session, envelope: Envelope, address: str, options: list[str]
    ) -> str:
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(  # noqa: N802
        self, server: SMTP, session: Session, envelope: Envelope
    ) -> str:
        self.handed.append(len(envelope.original_content or b""))
        return "250 OK"


async def _send(port: int, data: bytes, size: int | None = None) -> str:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)

    async def reply() -> str:
        while True:
            line = (await reader.readline()).decode()
            if line[3:4] != "-":
                return line.strip()

    await reply()
    writer.write(b"EHLO c\r\n")
    await reply()
    extra = f" SIZE={size}" if size is not None else ""
    writer.write(f"MAIL FROM:<a@b.io>{extra}\r\n".encode())
    answer = await reply()
    if not answer.startswith("250"):
        writer.close()
        return answer
    writer.write(b"RCPT TO:<x@in.example.com>\r\nDATA\r\n")
    await reply()
    await reply()
    writer.write(data + b"\r\n.\r\n")
    await writer.drain()
    answer = await reply()
    writer.close()
    return answer


async def test_the_listener_refuses_past_25_mib_before_handing_anything_over() -> None:
    handler = _AcceptAll()
    server = await asyncio.get_running_loop().create_server(
        smtp_factory(handler), host="127.0.0.1", port=0
    )
    port = server.sockets[0].getsockname()[1]
    try:
        line = b"x" * 998 + b"\r\n"
        over = line * (INBOUND_EMAIL_MAX_BYTES // len(line) + 2)
        assert (await _send(port, over)).startswith("552")
        assert (await _send(port, b"small", size=INBOUND_EMAIL_MAX_BYTES + 1)).startswith("552")
        assert handler.handed == []
        assert (await _send(port, b"small")).startswith("250")
        assert handler.handed == [len(b"small\r\n")]
    finally:
        server.close()
        await server.wait_closed()
