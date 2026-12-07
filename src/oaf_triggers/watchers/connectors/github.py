# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``github.new_issue``: new issues in a repository (P4S-30, Gaps G16).

M5's catalogue gives the ``github_token`` connection kind the route ``https://api.github.com`` and
admits ``GET /repos/{repository}/issues`` with ``state``, ``sort``, ``direction``, ``page`` and
``per_page`` — which is the one call this poller makes. The repository is the **connection's** own
setting (``ConnectionInfo.repository``), never the watcher's, so a watcher cannot point a
connection at a repository its owner did not choose. ``params`` is ``{repository, labels?}`` in the
contract; the repository is read from the connection and a ``repository`` in ``params`` that
disagrees with it is refused rather than preferred.

**The item's identity is the issue number**, as M11 section 2 says ("the message id or the issue
number"); the key stored is its hash (``items.item_key``). It is not namespaced by the repository
and does not need to be: ``watcher_seen`` is keyed by (tenant, trigger) and a trigger names one
connection, so two watchers of two repositories never compare keys. If a connection is ever
re-pointed at another repository, ``request`` refuses the poll rather than letting issue 7 of the
new one read as seen.

**A pull request is not an issue.** GitHub's issues endpoint lists both, and every pull request
carries ``pull_request`` in its object; those are dropped here, because a workflow watching for
new issues that fires on every pull request is the kind of thing nobody notices until it has run a
hundred times.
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

HOST = "api.github.com"
ACCEPT = "application/vnd.github+json"
#: One page, newest first: the same reasoning as Gmail's.
PAGE_SIZE = 50
#: ``owner/name``, which is what the connection's setting holds.
MAX_REPOSITORY = 140
MAX_LABELS = 10


def request(info: ConnectionInfo, params: dict[str, Any]) -> ConnectorRequest:
    """The list request for this poll, from the **connection's** repository."""
    repository = info.repository
    if not isinstance(repository, str) or "/" not in repository:
        raise UnpollableConnector("the connection names no repository")
    if len(repository) > MAX_REPOSITORY:
        raise UnpollableConnector("the connection's repository is longer than the catalogue's")
    asked = params.get("repository")
    if isinstance(asked, str) and asked and asked != repository:
        # The watcher was created against another repository, or the connection was re-pointed.
        # Either way an operator decides, and meanwhile nothing is polled under the wrong one.
        raise UnpollableConnector("the watcher's repository is not the connection's")
    labels = params.get("labels") or []
    if not isinstance(labels, list) or not all(isinstance(label, str) for label in labels):
        raise UnpollableConnector("the watcher's labels are not a list of names")
    if len(labels) > MAX_LABELS:
        raise UnpollableConnector(f"the watcher names more than {MAX_LABELS} labels")
    query = f"state=open&sort=created&direction=desc&per_page={PAGE_SIZE}"
    if labels:
        query += "&labels=" + quote(",".join(labels), safe="")
    return ConnectorRequest(
        url=f"https://{HOST}/repos/{quote(repository, safe='/')}/issues?{query}",
        accept=ACCEPT,
    )


def parse(body: bytes) -> list[Item]:
    """The issues the answer lists, newest first, pull requests dropped."""
    try:
        answer = json.loads(body)
    except ValueError as exc:
        raise SourceUnreadable("the GitHub answer is not JSON") from exc
    if not isinstance(answer, list):
        # GitHub answers an object for an error, which M10 has already turned into a non-2xx for
        # anything it refused; an object here is an answer this poller does not understand.
        raise SourceUnreadable("the GitHub answer is not a list")
    items: list[Item] = []
    for issue in answer:
        if not isinstance(issue, dict):
            raise SourceUnreadable("a listed GitHub issue is not an object")
        if issue.get("pull_request") is not None:
            continue
        number = issue.get("number")
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            raise SourceUnreadable("a listed GitHub issue has no number")
        node = issue.get("node_id")
        data: dict[str, Any] = {"number": number}
        for field in ("title", "html_url", "state"):
            value = issue.get(field)
            if isinstance(value, str):
                data[field] = value
        if isinstance(node, str) and node:
            data["node_id"] = node
        # The hash of the identity, as ``watcher_seen`` holds it (``items.item_key``).
        items.append(Item(key=item_key(str(number)), data=data))
    return items
