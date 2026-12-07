# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Which watcher kinds this service serves, which it refuses, and with which code (P4S-30).

No database: ``refuse_unserved_watcher`` and ``watcher_row`` are the two questions both
``createTrigger`` and a workflow's trigger node ask, so they can be asked here directly. The
end-to-end half of the ``createTrigger`` path is
``tests/db/test_admin.py::test_imap_watcher_refused_as_an_unavailable_watcher_kind``.

**The node path is asserted here too, and not only through the helper.** The workflow suite's
connector case (``tests/db/test_workflow_triggers.py``) plants a plain ``rss`` source with a
connection and expects the 409, so it would still pass if the node path stopped asking this
question and went back to its own condition -- and IMAP would publish with the wrong code. So
``_node_rows`` is called directly below as well.
"""

import importlib
import json
from typing import Any, cast

import pytest
from oaf_kernel.contracts.m08_workflows import TriggerNodeSpec
from oaf_kernel.contracts.m11_triggers import ConnectorWatcher, WatcherSpec
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid

from oaf_triggers.admin.service import (
    SERVED_CONNECTOR_KINDS,
    UNAVAILABLE_WATCHER_KINDS,
    TriggerService,
    refuse_unserved_watcher,
    watcher_row,
)
from oaf_triggers.watchers.connectors import CONNECTORS

#: A well-formed connection id. **The prefix matters**: an earlier form of this file used ``con_``,
#: which every test still passed, because the refusal happened before anything parsed the id. The
#: two kinds became servable and the same constant answered ``request.bad_id`` -- so the planted
#: value had always been wrong and nothing could say so.
CONNECTION = "conn_" + "1" * 32


def _params(kind: str) -> dict[str, Any]:
    return {
        "imap.new_message": {"mailbox": "INBOX"},
        "gmail.new_message": {"query": "in:inbox is:unread"},
        "github.new_issue": {"repository": "acme/widgets", "labels": ["bug"]},
    }[kind]


def _connector(kind: str) -> WatcherSpec:
    return WatcherSpec(
        source=ConnectorWatcher(kind=kind, params=_params(kind)), connection_id=CONNECTION
    )


def test_imap_is_unavailable_rather_than_merely_unbuilt() -> None:
    """``imap.new_message`` has no poller in phase 4 by design, so it answers
    ``watcher.kind_unavailable`` (400) -- the code the kernel's M11 suite asserts -- and not the
    409 every kind that is simply not wired up yet shares."""
    with pytest.raises(ApiError) as refused:
        refuse_unserved_watcher(_connector("imap.new_message"))
    assert (refused.value.code, refused.value.status) == ("watcher.kind_unavailable", 400)


@pytest.mark.parametrize("kind", ["gmail.new_message", "github.new_issue"])
def test_the_two_served_connector_kinds_are_accepted(kind: str) -> None:
    """**This is the test that changed when the pollers landed**, and its previous form said so:
    these two answered the blanket 409 while they had none. The row names the kind, the connection
    and the kind's own parameters -- and no URL, because the connection decides where it polls."""
    assert kind not in UNAVAILABLE_WATCHER_KINDS
    assert kind in SERVED_CONNECTOR_KINDS
    refuse_unserved_watcher(_connector(kind))  # returns
    row = watcher_row(_connector(kind))
    assert row["source"] == kind
    assert row["url"] is None
    assert row["connection_id"] == to_uuid(CONNECTION, "conn")
    assert json.loads(row["params"]) == _params(kind)


def test_the_served_kinds_are_exactly_the_kinds_with_pollers() -> None:
    """The control that no two of these lists are hand-maintained into disagreement: what the
    service accepts is read from the pollers, and what the database admits is ``0012``'s check."""
    revision = importlib.import_module("oaf_triggers.migrations.versions.0012_connector_watchers")
    assert SERVED_CONNECTOR_KINDS == {connector.kind for connector in CONNECTORS}
    assert UNAVAILABLE_WATCHER_KINDS.isdisjoint(SERVED_CONNECTOR_KINDS)
    assert set(revision.SOURCES) == {"rss", "http_poll"} | SERVED_CONNECTOR_KINDS


def test_a_plain_source_with_a_connection_is_still_refused() -> None:
    """A sample-watcher source that names a connection is not a shape this service serves: the
    sample watcher is credential-free, so the connection would be stored and never used."""
    with pytest.raises(ApiError) as refused:
        refuse_unserved_watcher(WatcherSpec(source="rss", connection_id=CONNECTION))
    assert refused.value.code == "trigger.kind_not_available"


def test_the_sample_watcher_is_served() -> None:
    """The control: a credential-free sample watcher passes the predicate, so the refusals above
    are about connectors and not about every watcher reaching this function."""
    refuse_unserved_watcher(WatcherSpec(source="rss", url="https://example.test/feed.xml"))
    refuse_unserved_watcher(WatcherSpec(source="http_poll", url="https://example.test/items"))


def _node(spec: WatcherSpec) -> TriggerNodeSpec:
    return TriggerNodeSpec(node_id="watch", kind="watcher", spec=spec)


def _node_rows(spec: WatcherSpec) -> dict[str, Any]:
    """``_node_rows`` on this branch reads no instance state, so it is called unbound: if it ever
    starts reading one, this raises ``AttributeError`` and says so rather than passing quietly."""
    return TriggerService._node_rows(cast(Any, None), _node(spec))


def test_a_workflows_imap_watcher_node_is_refused_the_same_way() -> None:
    """The refusal a publish gets, with the node named: the same 400, because the node path asks
    the same question rather than carrying its own copy of the rule."""
    with pytest.raises(ApiError) as refused:
        _node_rows(_connector("imap.new_message"))
    assert (refused.value.code, refused.value.status) == ("watcher.kind_unavailable", 400)
    assert (refused.value.details or {}).get("node_id") == "watch"


def test_a_workflows_served_connector_nodes_are_accepted() -> None:
    """Both paths ask one function, so a workflow may publish the two kinds the service polls and
    gets the same row a ``createTrigger`` would write."""
    for kind in ("gmail.new_message", "github.new_issue"):
        row = _node_rows(_connector(kind))
        assert (row["source"], row["url"]) == (kind, None), kind
        assert row["connection_id"] == to_uuid(CONNECTION, "conn"), kind


def test_a_workflows_sample_watcher_node_is_served() -> None:
    """The control for the three above: a node the service does serve returns its row, and a
    sample watcher's row names its URL, no connection and no parameters."""
    row = _node_rows(WatcherSpec(source="rss", url="https://example.test/feed.xml"))
    assert row["url"] == "https://example.test/feed.xml"
    assert (row["connection_id"], row["params"]) == (None, "{}")
