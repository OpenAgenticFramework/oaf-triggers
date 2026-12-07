# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``rss`` source: an RSS 2.0 or Atom feed (contract M11 section 1, ``watchers.source``).

An item's key is the sha256 of its whole ``guid`` (Atom: ``id``), else its ``link``, else its
title and publication time together; an item with none of them has no identity and is skipped.
Each field is truncated to 4,096 characters only in the data kept for the run, never before
hashing, so two items that share a long prefix are two items.

The feed is outside text. It is parsed by expat with handlers that **raise** on a document type
declaration, on any entity declaration and on any external entity reference, so no entity,
internal or external, is ever declared or expanded (no billion laughs, no external fetch), whatever
the body's encoding (expat reads UTF-16 and the declared encodings itself, so a byte-level search
for ``<!DOCTYPE`` would miss them) and wherever in the body the declaration sits. The body is
capped before parsing. A link in an item is data for the run, never a request of this service.
"""

import xml.etree.ElementTree as ET
from typing import Any
from xml.parsers import expat

from oaf_triggers.watchers.items import Item, SourceUnreadable, item_key

__all__ = ["MAX_FEED_BYTES", "parse_feed"]

_TEXT_CAP = 4_096
_FIELDS = ("guid", "link", "title", "published", "summary")
#: The largest feed parsed (M10's ``MAX_RESPONSE_BODY_BYTES``).
MAX_FEED_BYTES = 4_194_304


class _Refused(Exception):
    """Raised from an expat handler: the document declares something it may not."""


def _refuse(*_args: object) -> int:
    raise _Refused


def _parse(body: bytes) -> ET.Element:
    """The document's root, parsed with every declaration refused (module docstring)."""
    builder = ET.TreeBuilder()
    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.data
    parser.StartDoctypeDeclHandler = _refuse
    parser.EntityDeclHandler = _refuse
    parser.UnparsedEntityDeclHandler = _refuse
    parser.ExternalEntityRefHandler = _refuse
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.Parse(body, True)
        return builder.close()
    except (_Refused, expat.ExpatError, AssertionError, IndexError):
        raise SourceUnreadable("the feed is not well-formed XML without declarations") from None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _text(element: ET.Element | None) -> str | None:
    """The element's whole text; truncated only where it is stored (``_shown``)."""
    if element is None:
        return None
    return "".join(element.itertext()).strip() or None


def _shown(value: str | None) -> str | None:
    return None if value is None else value[:_TEXT_CAP]


def _child(entry: ET.Element, *names: str) -> ET.Element | None:
    for child in entry:
        if _local(child.tag) in names:
            return child
    return None


def _link(entry: ET.Element) -> str | None:
    for child in entry:
        if _local(child.tag) != "link":
            continue
        href = child.get("href")  # Atom
        if href:
            rel = child.get("rel", "alternate")
            if rel == "alternate":
                return href
            continue
        value = _text(child)  # RSS
        if value:
            return value
    return None


def _item(entry: ET.Element) -> Item | None:
    data: dict[str, Any] = {
        "guid": _text(_child(entry, "guid", "id")),
        "link": _link(entry),
        "title": _text(_child(entry, "title")),
        "published": _text(_child(entry, "pubdate", "published", "updated", "date")),
        "summary": _text(_child(entry, "description", "summary", "content")),
    }
    if data["guid"]:
        identity = data["guid"]
    elif data["link"]:
        identity = data["link"]
    elif data["title"] or data["published"]:
        identity = f"{data['title'] or ''}\n{data['published'] or ''}"
    else:
        return None
    # The key is the hash of the whole identity; only what is kept for the run is truncated.
    return Item(key=item_key(identity), data={k: _shown(data[k]) for k in _FIELDS})


def parse_feed(body: bytes) -> list[Item]:
    """The feed's items in document order; ``SourceUnreadable`` for anything that is not one."""
    if len(body) > MAX_FEED_BYTES:
        raise SourceUnreadable("the feed is larger than 4 MiB")
    root = _parse(body)
    kind = _local(root.tag)
    if kind == "rss":
        channel = _child(root, "channel")
        entries = [] if channel is None else [e for e in channel if _local(e.tag) == "item"]
    elif kind == "feed":
        entries = [e for e in root if _local(e.tag) == "entry"]
    elif kind == "rdf":
        entries = [e for e in root if _local(e.tag) == "item"]
    else:
        raise SourceUnreadable("the document is not an RSS or Atom feed")
    found: dict[str, Item] = {}
    for entry in entries:
        item = _item(entry)
        if item is not None and item.key not in found:
            found[item.key] = item
    return list(found.values())
