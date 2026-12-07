# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""How a webhook call proves it comes from the trigger's sender, read from its headers alone.

Contract M11 fixes **that** a call carries a signature or a header key and that it is checked
before the body is parsed; it names no header and no signed message. This is the ``oaf`` profile
(phase 6 adds a per-endpoint ``signature_profile``, oaf-triggers#9, with ``oaf`` as its default):

* **Header key** (``auth_mode = header_key``): ``OAF-Webhook-Key: <key>``. The endpoint row holds
  the key's sha256 only; the offered key is hashed and compared in constant time. The body plays no
  part, so a header-key call is accepted or refused **before a byte of the body is read**.
* **Signature** (``auth_mode = signature``): ``OAF-Webhook-Timestamp: <unix seconds>`` and
  ``OAF-Webhook-Signature: v1=<hex HMAC-SHA256>``. The signed message is
  ``v1:<timestamp>:<delivery key or empty>:<raw body>``, so neither the timestamp nor the delivery
  key can be changed or stripped without breaking the signature. M3 computes and compares the MAC
  by the secret's **handle** (``verify_webhook_signature``, ruling R24); this module never holds
  the secret.

**Replays.** A signed call outside ``REPLAY_WINDOW_S`` of the receiver's clock is refused before M3
is asked, so a captured call cannot be replayed later; inside the window, the delivery key
(``Idempotency-Key``) is the firing key, so a replay is the same firing and starts nothing new
(contract section 2, the keyed retry). A signed call **must** carry one (400 otherwise), so no
captured signed call can start a second run.

A header key is a bearer secret: a timestamp beside it would be the sender's own unsigned claim,
so a header-key endpoint's replay protection is its delivery key alone (and TLS at the gateway),
which is what senders are told. The key stays optional there:
contract M11 section 2 says each keyless request is its own firing, and ruling L57 accepts the
duplicate runs that can follow.

Nothing here logs: a header value may be a secret, and a refusal says only which rule refused.
"""

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Literal

from starlette.datastructures import Headers

__all__ = [
    "DELIVERY_KEY",
    "HEADER_KEY",
    "REPLAY_WINDOW_S",
    "SIGNATURE",
    "TIMESTAMP",
    "Refused",
    "SignedCall",
    "delivery_key",
    "header_key_matches",
    "signed_call",
]

HEADER_KEY = "oaf-webhook-key"
SIGNATURE = "oaf-webhook-signature"
TIMESTAMP = "oaf-webhook-timestamp"
DELIVERY_KEY = "idempotency-key"

#: How far a signed call's timestamp may be from the receiver's clock, either way.
REPLAY_WINDOW_S = 300

#: A header longer than this is refused unread; every value here is far shorter.
_MAX_HEADER = 512
# A delivery key: printable, no spaces, at most 200 characters (A80's bound on a firing key).
_DELIVERY = re.compile(r"[!-~]{1,200}")
_TIMESTAMP = re.compile(r"[0-9]{1,12}")
_SIGNATURE = re.compile(r"v1=([0-9a-fA-F]{64})")


class Refused(Exception):
    """The call is not authenticated: ``webhook.unauthenticated`` (401). Carries no value."""

    def __init__(self, reason: Literal["missing", "malformed", "stale", "wrong"]) -> None:
        super().__init__(reason)
        self.reason = reason


def _one(headers: Headers, name: str) -> str | None:
    found = headers.getlist(name)
    if not found:
        return None
    if len(found) > 1 or len(found[0]) > _MAX_HEADER:
        raise Refused("malformed")
    return found[0]


def delivery_key(headers: Headers) -> str | None:
    """The sender's delivery key, or ``None`` (each keyless call is its own firing).

    Read only after the call is authenticated; a malformed one is ``request.validation``, raised
    by the caller, and never echoed.
    """
    found = headers.getlist(DELIVERY_KEY)
    if not found:
        return None
    if len(found) > 1 or not _DELIVERY.fullmatch(found[0]):
        raise ValueError("delivery key")
    return found[0]


def header_key_matches(headers: Headers, key_hash: str) -> None:
    """Accept the offered header key if its sha256 is the stored one, else ``Refused``."""
    offered = _one(headers, HEADER_KEY)
    if not offered:
        raise Refused("missing")
    digest = hashlib.sha256(offered.encode("latin-1")).hexdigest()
    if not hmac.compare_digest(digest, key_hash):
        raise Refused("wrong")


@dataclass(frozen=True)
class SignedCall:
    """The parts of a signed call M3 checks: the timestamp and the MAC, from the headers."""

    timestamp: str
    signature: bytes = b""

    def message(self, key: str | None, body: bytes) -> bytes:
        return b"v1:" + self.timestamp.encode() + b":" + (key or "").encode() + b":" + body


def signed_call(headers: Headers, now: float) -> SignedCall:
    """The timestamp and signature, checked for shape and freshness; ``Refused`` otherwise.

    Header checks only: the body is not read until these pass.
    """
    stamp = _one(headers, TIMESTAMP)
    offered = _one(headers, SIGNATURE)
    if not stamp or not offered:
        raise Refused("missing")
    matched = _SIGNATURE.fullmatch(offered.strip())
    if not _TIMESTAMP.fullmatch(stamp) or matched is None:
        raise Refused("malformed")
    if abs(now - int(stamp)) > REPLAY_WINDOW_S:
        raise Refused("stale")
    return SignedCall(timestamp=stamp, signature=bytes.fromhex(matched.group(1)))
