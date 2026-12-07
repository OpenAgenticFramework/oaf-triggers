# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Each connector kind's request and parse, with no database (P4S-30, oaf-triggers#7).

The end-to-end half -- A16, the binding, the secret, the runs -- is
``tests/db/test_connectors.py``. This is the part that needs nothing: what URL a poll builds from
a connection, which connections it refuses to build one from **before any secret is asked for**,
and what an answer becomes.

**Every refusal here is ``UnpollableConnector``**, which the loop reads as
``watcher.connection_needs_attention``: a connection an operator has to look at, counted apart
from a source that simply would not answer (``SourceUnreadable``). Keeping them apart is the point
-- a wrong connection that reported "unreachable" would retry for ever against a service that was
never going to say yes.
"""

import json
from typing import Any

import pytest
from oaf_kernel.contracts.m05_tools import ConnectionInfo

from oaf_triggers.watchers.connectors import CONNECTORS, connector_for
from oaf_triggers.watchers.connectors.base import SourceUnreadable, UnpollableConnector
from oaf_triggers.watchers.connectors.github import HOST as GITHUB_HOST
from oaf_triggers.watchers.connectors.gmail import HOST as GMAIL_HOST
from oaf_triggers.watchers.items import item_key

REPOSITORY = "acme/widgets"


def _info(watcher_kind: str, **over: Any) -> ConnectionInfo:
    """The connection M5 answers for a watcher of this kind, with any field overridden.

    The parameter is named for the **watcher** kind on purpose: ``kind`` is a field of the
    connection, so a test overriding it (``_info(kind, kind="postgres")``) has to be able to say
    which one it means.
    """
    gmail_watcher = watcher_kind == "gmail.new_message"
    fields: dict[str, Any] = {
        "connection_id": "conn_" + "1" * 32,
        "name": "the owner's account",
        "kind": "gmail" if gmail_watcher else "github_token",
        "status": "ok",
        "repository": None if gmail_watcher else REPOSITORY,
        "secret_hosts": (GMAIL_HOST if gmail_watcher else GITHUB_HOST,),
        "secret_id": "sec_" + "a" * 32,
    }
    return ConnectionInfo(**{**fields, **over})


def _connector(kind: str) -> Any:
    found = connector_for(kind)
    assert found is not None, kind
    return found


# -- the request -------------------------------------------------------------------------------


def test_gmail_asks_one_page_of_the_default_mailbox() -> None:
    request = _connector("gmail.new_message").request(_info("gmail.new_message"), {})
    assert request.url.startswith(f"https://{GMAIL_HOST}/gmail/v1/users/me/messages?")
    assert "q=in%3Ainbox" in request.url
    assert "maxResults=" in request.url


def test_gmail_sends_the_watchers_query_escaped() -> None:
    """A Gmail search is the watcher's own parameter, so it is escaped into the query string
    rather than concatenated: a query with an ``&`` in it cannot add a parameter of its own."""
    request = _connector("gmail.new_message").request(
        _info("gmail.new_message"), {"query": "is:unread&maxResults=500"}
    )
    assert "q=is%3Aunread%26maxResults%3D500" in request.url
    assert request.url.count("maxResults=") == 1


def test_github_asks_the_connections_repository_and_not_the_watchers() -> None:
    """**The repository is the connection's** (``ConnectionInfo.repository``), so a watcher cannot
    point someone's token at a repository they did not choose. A ``repository`` in ``params`` that
    disagrees is refused rather than preferred -- which is also what a re-pointed connection looks
    like."""
    request = _connector("github.new_issue").request(_info("github.new_issue"), {})
    assert request.url.startswith(f"https://{GITHUB_HOST}/repos/{REPOSITORY}/issues?")
    with pytest.raises(UnpollableConnector):
        _connector("github.new_issue").request(
            _info("github.new_issue"), {"repository": "someone/else"}
        )


def test_github_labels_are_a_list_of_names() -> None:
    request = _connector("github.new_issue").request(
        _info("github.new_issue"), {"labels": ["bug", "needs triage"]}
    )
    assert "labels=bug%2Cneeds%20triage" in request.url
    for wrong in ({"labels": "bug"}, {"labels": [1]}, {"labels": ["x"] * 11}):
        with pytest.raises(UnpollableConnector):
            _connector("github.new_issue").request(_info("github.new_issue"), wrong)


def test_github_refuses_a_connection_with_no_repository() -> None:
    with pytest.raises(UnpollableConnector):
        _connector("github.new_issue").request(_info("github.new_issue", repository=None), {})


@pytest.mark.parametrize("kind", [c.kind for c in CONNECTORS])
def test_a_connection_of_another_kind_is_refused(kind: str) -> None:
    """Before any secret is asked for: a ``github_token`` cannot be sent to Gmail, nor the other
    way round, whatever the watcher row says."""
    with pytest.raises(UnpollableConnector):
        _connector(kind).request(_info(kind, kind="postgres"), {})


@pytest.mark.parametrize("kind", [c.kind for c in CONNECTORS])
def test_a_host_the_connection_does_not_admit_is_refused(kind: str) -> None:
    """``secret_hosts`` is the connection's own list of hosts its secret may reach (R29). A poller
    whose endpoint is not in it builds no request at all, so the path written in this repository
    cannot send a secret anywhere the connection does not name."""
    with pytest.raises(UnpollableConnector):
        _connector(kind).request(_info(kind, secret_hosts=("example.test",)), {})
    with pytest.raises(UnpollableConnector):
        _connector(kind).request(_info(kind, secret_hosts=()), {})


# -- the answer --------------------------------------------------------------------------------


def test_gmail_lists_message_ids_and_an_empty_mailbox_is_zero_items() -> None:
    body = json.dumps({"messages": [{"id": "18f", "threadId": "t1"}, {"id": "190"}]}).encode()
    items = _connector("gmail.new_message").parse(body)
    assert [i.key for i in items] == [item_key("18f"), item_key("190")]
    assert items[0].data["message_id"] == "18f"
    # Gmail answers an object with no ``messages`` key for an empty mailbox.
    assert _connector("gmail.new_message").parse(b"{}") == []


def test_github_drops_pull_requests() -> None:
    """GitHub's issues endpoint lists both; a watcher for new issues that fired on every pull
    request is the kind of thing nobody notices until it has run a hundred times."""
    body = json.dumps(
        [
            {"number": 7, "title": "a bug", "state": "open"},
            {"number": 8, "title": "a change", "pull_request": {"url": "u"}},
            {"number": 9, "title": "another bug"},
        ]
    ).encode()
    items = _connector("github.new_issue").parse(body)
    assert [i.key for i in items] == [item_key("7"), item_key("9")]
    assert items[0].data["number"] == 7


@pytest.mark.parametrize("kind", [c.kind for c in CONNECTORS])
def test_the_stored_key_is_the_hash_of_the_identity_and_not_the_identity(kind: str) -> None:
    """``watcher_seen`` holds a hex sha256 and ``record_watcher_firing`` refuses anything else, so
    a poller that stored the raw id would fail at the firing rather than here."""
    body = (
        json.dumps({"messages": [{"id": "18f"}]}).encode()
        if kind == "gmail.new_message"
        else json.dumps([{"number": 18}]).encode()
    )
    identity = "18f" if kind == "gmail.new_message" else "18"
    (item,) = _connector(kind).parse(body)
    assert item.key == item_key(identity)
    assert item.key != identity
    assert len(item.key) == 64 and all(c in "0123456789abcdef" for c in item.key)


@pytest.mark.parametrize("kind", [c.kind for c in CONNECTORS])
def test_an_answer_of_the_wrong_shape_is_unreadable_not_unpollable(kind: str) -> None:
    """One failed poll, as an unreadable feed is -- **not** ``connection_needs_attention``: the
    connection is fine and the answer was not. Three in a row make the watcher ``failing``."""
    for body in (b"not json", b"[1, 2]" if kind == "gmail.new_message" else b'{"issues": []}'):
        with pytest.raises(SourceUnreadable):
            _connector(kind).parse(body)


def test_github_refuses_an_issue_with_no_usable_number() -> None:
    """The number is the identity, so an answer without one is unreadable rather than silently
    skipped: skipping it would record the rest as seen and lose that item for good."""
    for issue in ({"title": "x"}, {"number": "7"}, {"number": True}, {"number": 0}):
        with pytest.raises(SourceUnreadable):
            _connector("github.new_issue").parse(json.dumps([issue]).encode())


def test_the_sample_watchers_sources_have_no_connector() -> None:
    """The control for every parametrisation above: ``connector_for`` is what the loop asks to
    decide which kind of watcher it is holding, and it must say "none" for the sample watcher."""
    assert connector_for("rss") is None
    assert connector_for("http_poll") is None
    assert connector_for("imap.new_message") is None, "no poller in phase 4 (P4S-30)"


@pytest.mark.parametrize("kind", [c.kind for c in CONNECTORS])
def test_a_connection_already_needing_attention_is_not_polled(kind: str) -> None:
    """**A decision, recorded here:** M5 marks a connection ``needs_attention`` when its secret
    has been refused (a broker reports it after a 401). Polling it every interval would keep
    sending a credential the service has already refused, and the failure would be recorded
    against the source rather than the connection. ``untested`` is deliberately still polled -- a
    watcher is a legitimate first use of a connection nothing has exercised yet."""
    with pytest.raises(UnpollableConnector):
        _connector(kind).request(_info(kind, status="needs_attention"), {})
    _connector(kind).request(_info(kind, status="untested"), {})  # returns
