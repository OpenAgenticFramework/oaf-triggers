# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What a watcher source yields: items, each with the key it is remembered by.

An item's **key** is the hex sha256 of its identity, never the item itself (``watcher_seen`` holds
the key and nothing else, contract M11 section 1). Its **data** is the run's input, outside text
(design 6.5). The **whole** run input (the item with its wrapper and metadata) is held to the event
payload limit, 64 KiB as JSON: an item whose run input is larger starts no run and is recorded as
skipped (``item_too_large``) and seen, so it never blocks the items after it.
"""

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

__all__ = ["MAX_ITEM_BYTES", "Item", "SourceUnreadable", "item_key", "run_input"]

#: The largest item passed to a run whole (the contract's event payload limit, 64 KiB).
MAX_ITEM_BYTES = 65_536


class SourceUnreadable(Exception):
    """The source answered, but not in the shape its kind promises. The message names the rule,
    never the content."""


def item_key(identity: str) -> str:
    return hashlib.sha256(identity.encode()).hexdigest()


@dataclass(frozen=True)
class Item:
    key: str
    data: dict[str, Any] = field(repr=False)


def run_input(source: str, item: Item) -> dict[str, Any] | None:
    """The run's input for one item, or None when the whole of it is over ``MAX_ITEM_BYTES``."""
    payload = {"watcher": {"source": source, "item_key": item.key}, "item": item.data}
    size = len(json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str).encode())
    return payload if size <= MAX_ITEM_BYTES else None
