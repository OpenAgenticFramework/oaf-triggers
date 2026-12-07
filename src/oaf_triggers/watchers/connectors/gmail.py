# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``gmail.new_message``: new messages in a Gmail mailbox (P4S-30, Gaps G16).

M5's catalogue gives the ``gmail`` connection kind the route ``https://gmail.googleapis.com`` and
admits ``GET /gmail/v1/users/me/messages``, which is the one call this poller makes. ``params`` is
``{query?}`` — a Gmail search, default ``in:inbox`` (M11 section 2) — and the item's identity is the
**message id**, which is what a re-delivered or re-labelled message keeps; the key stored is its
hash (``items.item_key``).

The list call answers ids only (``{"messages": [{"id", "threadId"}], …}``); the message itself is
another request per item and is **not** made here. A run's input therefore carries the id and the
thread, and the workflow fetches the body through its own connection if it needs it: a poll that
read every message would hold mail content in this process, which keeps out of it, and would
turn one poll into one request per new message.
"""

import json
from typing import Any
from urllib.parse import quote

from oaf_kernel.contracts.m05_tools import ConnectionInfo

from oaf_triggers.watchers.connectors.base import (
    ConnectorRequest,
    SourceUnreadable,
    UnpollableConnector,
)
from oaf_triggers.watchers.items import Item, item_key

HOST = "gmail.googleapis.com"
ACCEPT = "application/json"
DEFAULT_QUERY = "in:inbox"
#: A Gmail search is a short string; a longer one is the caller's mistake, not a request to send.
MAX_QUERY = 512
#: One page. A watcher starts a run per new item, and ``max_starts_per_minute`` bounds the firings;
#: a poll that walked every page would hold a mailbox in memory to find the same new messages the
#: next poll would see anyway (M11: an item left unseen is polled again).
PAGE_SIZE = 50


def request(info: ConnectionInfo, params: dict[str, Any]) -> ConnectorRequest:
    """The list request for this poll. ``info`` is M5's ``ConnectionInfo``; unused here beyond the
    checks its caller already made, because a Gmail connection names no setting (its catalogue
    entry has ``settings []``) and the mailbox is the credential's own."""
    query = params.get("query", DEFAULT_QUERY)
    if not isinstance(query, str) or not query.strip():
        query = DEFAULT_QUERY
    if len(query) > MAX_QUERY:
        raise UnpollableConnector(f"the watcher's Gmail query is longer than {MAX_QUERY}")
    del info
    return ConnectorRequest(
        url=(
            f"https://{HOST}/gmail/v1/users/me/messages"
            f"?maxResults={PAGE_SIZE}&q={quote(query, safe='')}"
        ),
        accept=ACCEPT,
    )


def parse(body: bytes) -> list[Item]:
    """The messages the answer lists, newest first as Gmail returns them.

    An empty mailbox answers ``{}`` with **no** ``messages`` key at all, which is zero items and
    not an unreadable answer -- the distinction matters, because an unreadable answer counts a
    failure towards ``failing`` and zero items does not.
    """
    try:
        answer = json.loads(body)
    except ValueError as exc:
        raise SourceUnreadable("the Gmail answer is not JSON") from exc
    if not isinstance(answer, dict):
        raise SourceUnreadable("the Gmail answer is not an object")
    listed = answer.get("messages", [])
    if listed is None:
        return []
    if not isinstance(listed, list):
        raise SourceUnreadable("the Gmail answer's messages are not a list")
    items: list[Item] = []
    for message in listed:
        if not isinstance(message, dict):
            raise SourceUnreadable("a listed Gmail message is not an object")
        key = message.get("id")
        if not isinstance(key, str) or not key:
            raise SourceUnreadable("a listed Gmail message has no id")
        data: dict[str, Any] = {"message_id": key}
        thread = message.get("threadId")
        if isinstance(thread, str) and thread:
            data["thread_id"] = thread
        # ``watcher_seen`` holds the hex sha256 of an item's identity, never the identity
        # (``items.item_key``), and ``record_watcher_firing`` refuses any other shape.
        items.append(Item(key=item_key(key), data=data))
    return items
