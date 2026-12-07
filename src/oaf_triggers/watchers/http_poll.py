# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``http_poll`` source: a JSON array at a URL (contract M11 section 1, ``watchers.source``).

Each element is an object; its key is the sha256 of the canonical JSON of its ``id`` field (so the
number ``1`` and the string ``"1"`` are different items). An element that is not an object, or has
no ``id``, has no identity and is skipped. The plan's ``item_key_path`` is not in the contract's
``WatcherSpec``, so the field is always ``id`` (ruling in the pull request).
"""

import json
from typing import Any

from oaf_triggers.watchers.items import Item, SourceUnreadable, item_key

__all__ = ["ITEM_KEY_FIELD", "parse_items"]

ITEM_KEY_FIELD = "id"


def parse_items(body: bytes) -> list[Item]:
    """The array's items in order; ``SourceUnreadable`` unless the body is a JSON array."""
    try:
        document: Any = json.loads(body)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise SourceUnreadable("the body is not JSON") from None
    if not isinstance(document, list):
        raise SourceUnreadable("the body is not a JSON array")
    found: dict[str, Item] = {}
    for element in document:
        if not isinstance(element, dict) or element.get(ITEM_KEY_FIELD) is None:
            continue
        identity = json.dumps(element[ITEM_KEY_FIELD], sort_keys=True, separators=(",", ":"))
        key = item_key(identity)
        if key not in found:
            found[key] = Item(key=key, data=element)
    return list(found.values())
