# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What every connector kind shares: its request, and the two ways a poll can be unreadable.

Here rather than in ``__init__`` so a kind module can import it without importing the package that
imports the kind modules.
"""

from dataclasses import dataclass

__all__ = ["ConnectorRequest", "SourceUnreadable", "UnpollableConnector"]


class UnpollableConnector(Exception):
    """This watcher cannot be polled as it stands: the connection is of the wrong kind, names a
    host its own ``secret_hosts`` does not, or lacks a setting the request needs.

    Raised **before** any secret is asked for, and read by the loop as
    ``watcher.connection_needs_attention`` -- which is what a revoked or re-pointed connection
    looks like from here, and is a thing an operator fixes rather than a poll that failed.
    """


class SourceUnreadable(Exception):
    """The answer is not the shape this kind answers with. One failed poll, as the sample
    watcher's unreadable feed is: three in a row make the watcher ``failing``."""


@dataclass(frozen=True)
class ConnectorRequest:
    """One ``GET`` for one poll: where, and what to accept."""

    url: str
    accept: str
