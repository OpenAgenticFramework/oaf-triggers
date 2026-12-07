# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``oaf`` profile's header checks, which need no database (``oaf_triggers.webhooks``)."""

import hashlib

import pytest
from starlette.datastructures import Headers

from oaf_triggers.webhooks import signature
from oaf_triggers.webhooks.signature import REPLAY_WINDOW_S, Refused

NOW = 1_800_000_000.0
MAC = "ab" * 32


def headers(*pairs: tuple[str, str]) -> Headers:
    return Headers(raw=[(k.lower().encode(), v.encode("latin-1")) for k, v in pairs])


def test_a_header_key_is_compared_by_its_hash() -> None:
    stored = hashlib.sha256(b"the-key").hexdigest()
    signature.header_key_matches(headers(("OAF-Webhook-Key", "the-key")), stored)
    for offered in (("OAF-Webhook-Key", "the-key "), ("OAF-Webhook-Key", stored)):
        with pytest.raises(Refused) as refused:
            signature.header_key_matches(headers(offered), stored)
        assert refused.value.reason == "wrong"
    with pytest.raises(Refused, match="missing"):
        signature.header_key_matches(headers(), stored)
    twice = headers(("OAF-Webhook-Key", "the-key"), ("OAF-Webhook-Key", "the-key"))
    with pytest.raises(Refused, match="malformed"):
        signature.header_key_matches(twice, stored)


@pytest.mark.parametrize("offset", [-REPLAY_WINDOW_S, 0, REPLAY_WINDOW_S])
def test_a_signed_call_inside_the_window_is_read(offset: int) -> None:
    stamp = str(int(NOW + offset))
    call = signature.signed_call(
        headers(("OAF-Webhook-Timestamp", stamp), ("OAF-Webhook-Signature", f"v1={MAC}")), NOW
    )
    assert call.signature == bytes.fromhex(MAC)
    assert call.message("k", b"{}") == f"v1:{stamp}:k:{{}}".encode()
    assert call.message(None, b"{}") == f"v1:{stamp}::{{}}".encode()


@pytest.mark.parametrize("offset", [-REPLAY_WINDOW_S - 1, REPLAY_WINDOW_S + 1, -86400])
def test_a_signed_call_outside_the_window_is_stale(offset: int) -> None:
    stamp = str(int(NOW + offset))
    with pytest.raises(Refused) as refused:
        signature.signed_call(
            headers(("OAF-Webhook-Timestamp", stamp), ("OAF-Webhook-Signature", f"v1={MAC}")),
            NOW,
        )
    assert refused.value.reason == "stale"


@pytest.mark.parametrize(
    "pairs",
    [
        (("OAF-Webhook-Timestamp", "1800000000"), ("OAF-Webhook-Signature", "v1=" + "a" * 63)),
        (("OAF-Webhook-Timestamp", "1800000000"), ("OAF-Webhook-Signature", "v2=" + MAC)),
        (("OAF-Webhook-Timestamp", "-5"), ("OAF-Webhook-Signature", "v1=" + MAC)),
        (("OAF-Webhook-Timestamp", "1.8e9"), ("OAF-Webhook-Signature", "v1=" + MAC)),
        (("OAF-Webhook-Timestamp", "1800000000"), ("OAF-Webhook-Signature", "v1=" + "z" * 64)),
    ],
)
def test_a_malformed_signed_call_is_refused(pairs: tuple[tuple[str, str], ...]) -> None:
    with pytest.raises(Refused) as refused:
        signature.signed_call(headers(*pairs), NOW)
    assert refused.value.reason == "malformed"


def test_a_missing_part_is_refused() -> None:
    for pairs in (
        (("OAF-Webhook-Signature", f"v1={MAC}"),),
        (("OAF-Webhook-Timestamp", "1800000000"),),
        (),
    ):
        with pytest.raises(Refused, match="missing"):
            signature.signed_call(headers(*pairs), NOW)


def test_the_delivery_key_is_printable_and_bounded() -> None:
    assert signature.delivery_key(headers()) is None
    assert signature.delivery_key(headers(("Idempotency-Key", "evt_1:a/b"))) == "evt_1:a/b"
    for bad in ("", "a b", "x" * 201, "tab\tkey"):
        with pytest.raises(ValueError):
            signature.delivery_key(headers(("Idempotency-Key", bad)))
    with pytest.raises(ValueError):
        signature.delivery_key(headers(("Idempotency-Key", "a"), ("Idempotency-Key", "a")))


def test_a_refusal_carries_no_header_value() -> None:
    with pytest.raises(Refused) as refused:
        signature.header_key_matches(
            headers(("OAF-Webhook-Key", "secret-value")), hashlib.sha256(b"x").hexdigest()
        )
    assert "secret-value" not in repr(refused.value) and "secret-value" not in str(refused.value)
