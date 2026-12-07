# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Connector watchers: the request each kind polls and how its answer becomes items (P4S-30).

Three kinds are in M11's type (``ConnectorWatcher``); **two have pollers**. ``imap.new_message``
has none by design — every watcher poll goes through M10's HTTP egress proxy (R8) and no IMAP
egress route exists, and M10's ``mail`` broker route does not change that (P4S-42: it needs a box
and a broker token, and a poll has neither). Creating one answers ``watcher.kind_unavailable``
(``admin.service.refuse_unserved_watcher``), and ``0012``'s check does not admit it into
``watchers.source`` either.

**Where the endpoint comes from, and what bounds it.** Each kind's route lives in M5's
connection-kind catalogue (`gmail` at ``https://gmail.googleapis.com`` with
``GET /gmail/v1/users/me/messages``; ``github_token`` at ``https://api.github.com`` with
``GET /repos/{repository}/issues``), and that catalogue is **oaf-api's**: this repository may not
read another module's code, so the two paths are written here. What keeps that honest is the answer
M5 gives the poll: ``ConnectionInfo.secret_hosts`` is the connection's own list of hosts its secret
may reach (R29), and ``check_host`` refuses to build a request for any other -- so a path written
here cannot send a secret anywhere the connection does not name. ``M10.proxy_fetch`` then applies
the operator's egress allowlist for route kind ``watcher`` on top (R8, R18), and this process
resolves no host and opens no socket of its own.

**An item's identity is the service's own id** (M11 section 2): Gmail's message id, GitHub's issue
number. What is stored is its hash (``items.item_key``), which is the firing key at every layer, so
it decides "already seen" -- and it must therefore come from the item and never from its content or
its position.

**The first poll of a connector watcher records what it finds as seen and starts nothing** (the
loop's ``_mark_all_seen``, when ``last_poll_at`` is null): a watcher created today does not replay
a mailbox. The sample watcher does not share that rule -- a feed is published history -- and the
loop says why.
"""

from collections.abc import Callable
from dataclasses import dataclass

from oaf_kernel.contracts.m05_tools import ConnectionInfo

from oaf_triggers.watchers.connectors import github, gmail
from oaf_triggers.watchers.connectors.base import (
    ConnectorRequest,
    SourceUnreadable,
    UnpollableConnector,
)
from oaf_triggers.watchers.items import Item

__all__ = [
    "CONNECTORS",
    "Connector",
    "ConnectorRequest",
    "SourceUnreadable",
    "UnpollableConnector",
    "connector_for",
]


@dataclass(frozen=True)
class Connector:
    """One connector-watcher kind: the connection it needs, its request, and its parse."""

    #: ``ConnectorWatcher.kind``, and the value ``watchers.source`` holds.
    kind: str
    #: The connection kind M5 must answer for this watcher (``ConnectionInfo.kind``).
    connection_kind: str
    #: The one host its request uses, which must be in the connection's ``secret_hosts``.
    host: str
    _request: Callable[[ConnectionInfo, dict[str, object]], ConnectorRequest]
    _parse: Callable[[bytes], list[Item]]

    def request(self, info: ConnectionInfo, params: dict[str, object]) -> ConnectorRequest:
        """The request for this poll, or ``UnpollableConnector``.

        The connection's kind, its status and its ``secret_hosts`` are checked here, before the
        secret is asked of M3: a poll that cannot name a host the connection admits never holds a
        value.
        """
        if info.kind != self.connection_kind:
            raise UnpollableConnector(f"{self.kind} needs a {self.connection_kind} connection")
        if info.status == "needs_attention":
            # The platform has already marked this connection as needing an owner (M5; a broker
            # reports it after a 401, oaf-runner#5). Polling it every interval would send a
            # credential the service has refused, and the answer would read as the source's fault
            # rather than the connection's. ``untested`` is *not* refused: a watcher is a
            # legitimate first use of a connection nothing has exercised yet.
            raise UnpollableConnector("the connection needs its owner's attention")
        if self.host not in tuple(info.secret_hosts or ()):
            raise UnpollableConnector(f"{self.host} is not one of the connection's secret hosts")
        return self._request(info, params)

    def parse(self, body: bytes) -> list[Item]:
        """The answer's items, newest first as each service returns them."""
        return self._parse(body)


CONNECTORS: tuple[Connector, ...] = (
    Connector(
        kind="gmail.new_message",
        connection_kind="gmail",
        host=gmail.HOST,
        _request=gmail.request,
        _parse=gmail.parse,
    ),
    Connector(
        kind="github.new_issue",
        connection_kind="github_token",
        host=github.HOST,
        _request=github.request,
        _parse=github.parse,
    ),
)


def connector_for(source: str) -> Connector | None:
    """The connector for a ``watchers.source``, or ``None`` for the sample watcher's sources."""
    return next((c for c in CONNECTORS if c.kind == source), None)
