# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The sample watcher's sources, read from their bytes: no database needed (oaf-triggers#3).

The feed and the array are outside text. The RSS parser refuses every declaration, in any encoding
and at any offset, so no entity is ever declared or expanded and nothing is fetched.
"""

import hashlib
import json

import pytest

from oaf_triggers.watchers.http_poll import parse_items
from oaf_triggers.watchers.items import MAX_ITEM_BYTES, Item, SourceUnreadable, run_input
from oaf_triggers.watchers.rss import MAX_FEED_BYTES, parse_feed


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


RSS = b"""<?xml version="1.0"?>
<rss version="2.0"><channel><title>t</title>
<item><guid>g-1</guid><link>https://e.example/1</link><title>One</title></item>
<item><link>https://e.example/2</link><title>Two</title></item>
<item><title>Three</title><pubDate>Tue, 17 Nov 2026 10:00:00 GMT</pubDate></item>
<item><description>no identity at all</description></item>
<item><guid>g-1</guid><title>duplicate</title></item>
</channel></rss>"""

ATOM = b"""<feed xmlns="http://www.w3.org/2005/Atom"><title>t</title>
<entry><id>urn:a</id><link rel="alternate" href="https://e.example/a"/><title>A</title>
<updated>2026-11-17T10:00:00Z</updated></entry>
<entry><link rel="self" href="https://e.example/self"/><link href="https://e.example/b"/></entry>
</feed>"""


def test_rss_item_key_is_guid_else_link_else_title_and_published() -> None:
    items = parse_feed(RSS)
    assert [i.key for i in items] == [
        sha("g-1"),
        sha("https://e.example/2"),
        sha("Three\nTue, 17 Nov 2026 10:00:00 GMT"),
    ]
    assert items[0].data["title"] == "One"


def test_atom_entries_use_id_and_the_alternate_link() -> None:
    items = parse_feed(ATOM)
    assert [i.key for i in items] == [sha("urn:a"), sha("https://e.example/b")]
    assert items[0].data["link"] == "https://e.example/a"


def test_a_utf16_feed_without_declarations_is_read() -> None:
    body = "<rss><channel><item><guid>ü</guid></item></channel></rss>".encode("utf-16")
    assert [i.key for i in parse_feed(body)] == [sha("ü")]


UTF16_DOCTYPE = (
    '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE rss [<!ENTITY x "y">]>'
    "<rss><channel><item><guid>&x;</guid></item></channel></rss>"
).encode("utf-16")
BILLION_LAUGHS = b"""<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol">
<!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
<!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>
<rss><channel><item><guid>&lol3;</guid></item></channel></rss>"""
EXTERNAL = b"""<?xml version="1.0"?>
<!DOCTYPE rss [<!ENTITY e SYSTEM "file:///etc/passwd">]>
<rss><channel><item><guid>&e;</guid></item></channel></rss>"""
EXTERNAL_DTD = b"""<?xml version="1.0"?>
<!DOCTYPE rss SYSTEM "http://169.254.169.254/x.dtd"><rss/>"""
PARAMETER = b"""<?xml version="1.0"?>
<!DOCTYPE rss [<!ENTITY % p SYSTEM "http://169.254.169.254/p"> %p;]><rss/>"""
# Past any fixed-size prefix a byte search might look at.
LATE = b'<?xml version="1.0"?>' + b"\n" * 8192 + b'<!DOCTYPE r [<!ENTITY e "x">]><rss/>'
UTF32_LIKE = (
    '<?xml version="1.0" encoding="UTF-16BE"?><!DOCTYPE r [<!ENTITY e "x">]><rss/>'
).encode("utf-16-be")


@pytest.mark.parametrize(
    "body",
    [UTF16_DOCTYPE, BILLION_LAUGHS, EXTERNAL, EXTERNAL_DTD, PARAMETER, LATE, UTF32_LIKE],
    ids=[
        "utf16-doctype",
        "billion-laughs",
        "external-entity",
        "external-dtd",
        "parameter",
        "late-doctype",
        "utf16be-doctype",
    ],
)
def test_every_declaration_is_refused_in_any_encoding_and_at_any_offset(body: bytes) -> None:
    with pytest.raises(SourceUnreadable):
        parse_feed(body)


@pytest.mark.parametrize(
    "body", [b"", b"<rss><x></rss>", b"not xml", b"<html><body/></html>", b"\xff\xfe\x00"]
)
def test_a_document_that_is_not_a_feed_is_unreadable(body: bytes) -> None:
    with pytest.raises(SourceUnreadable):
        parse_feed(body)


def test_a_feed_over_the_cap_is_refused_before_parsing() -> None:
    body = b"<rss><channel>" + b" " * MAX_FEED_BYTES + b"</channel></rss>"
    with pytest.raises(SourceUnreadable):
        parse_feed(body)


def test_http_poll_keys_on_the_canonical_id_and_skips_items_without_one() -> None:
    body = json.dumps(
        [{"id": 1}, {"id": "1"}, {"id": {"b": 2, "a": 1}}, {"name": "no id"}, 7, {"id": 1}]
    ).encode()
    items = parse_items(body)
    assert [i.key for i in items] == [sha("1"), sha('"1"'), sha('{"a":1,"b":2}')]


@pytest.mark.parametrize("body", [b"", b"{}", b'{"id": 1}', b"not json", b"\xff"])
def test_http_poll_needs_a_json_array(body: bytes) -> None:
    with pytest.raises(SourceUnreadable):
        parse_items(body)


def test_run_input_names_the_item_and_is_none_when_the_whole_input_is_too_large() -> None:
    small = Item(key=sha("a"), data={"id": "a"})
    assert run_input("http_poll", small) == {
        "watcher": {"source": "http_poll", "item_key": sha("a")},
        "item": {"id": "a"},
    }
    big = Item(key=sha("b"), data={"id": "b", "blob": "x" * MAX_ITEM_BYTES})
    assert run_input("rss", big) is None


def test_the_wrapper_counts_toward_the_limit() -> None:
    """An item that fits alone but not with its wrapper and metadata is too large."""
    data = {"id": "c", "blob": ""}
    data["blob"] = "x" * (MAX_ITEM_BYTES - len(json.dumps(data, separators=(",", ":"))))
    assert len(json.dumps(data, separators=(",", ":")).encode()) == MAX_ITEM_BYTES
    assert run_input("http_poll", Item(key=sha("c"), data=data)) is None


def test_long_identities_are_hashed_whole_and_truncated_only_where_kept() -> None:
    prefix = "g" * 5000
    body = (
        f"<rss><channel><item><guid>{prefix}-1</guid></item>"
        f"<item><guid>{prefix}-2</guid></item>"
        f"<item><link>https://e.example/{prefix}a</link></item>"
        f"<item><link>https://e.example/{prefix}b</link></item>"
        "</channel></rss>"
    ).encode()
    found = parse_feed(body)
    assert [i.key for i in found] == [
        sha(f"{prefix}-1"),
        sha(f"{prefix}-2"),
        sha(f"https://e.example/{prefix}a"),
        sha(f"https://e.example/{prefix}b"),
    ]
    assert all(len(i.data["guid"] or i.data["link"]) == 4096 for i in found)
