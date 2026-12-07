# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A watcher's sample (OpenAgenticFramework#612, #614): one fetch through M10, the newest item,
nothing written. No database needed: the egress is a recording stand-in, and the service paths that
need no row (``sample_watcher``, the kind check, the missing egress) are driven directly."""

import base64
from datetime import UTC, datetime
from typing import Any

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m10_runner import OutboundRequest, OutboundResponse
from oaf_kernel.contracts.m11_triggers import ConnectorWatcher, WatcherSpec
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_triggers.admin.service import TriggerService
from oaf_triggers.watchers.sample import sample_watcher

URL = "https://feeds.example.com/news.xml"

FEED = b"""<?xml version="1.0"?>
<rss version="2.0"><channel><title>t</title>
<item><guid>older</guid><title>Older post</title>
<pubDate>Thu, 26 Nov 2026 08:00:00 GMT</pubDate></item>
<item><guid>newest</guid><title>Newest post</title>
<pubDate>Sat, 28 Nov 2026 08:00:00 GMT</pubDate></item>
<item><guid>middle</guid><title>Middle post</title>
<pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate></item>
</channel></rss>"""

UNDATED = b"""<rss><channel>
<item><guid>first</guid><title>First</title></item>
<item><guid>second</guid><title>Second</title>
<pubDate>Sat, 28 Nov 2026 08:00:00 GMT</pubDate></item>
</channel></rss>"""


def _ctx(kind: str = "session") -> TenantContext:
    actor = Actor(kind="run", id="run_planted") if kind == "run" else Actor(kind="user", id="usr_p")
    return TenantContext(
        tenant_id="ten_planted",
        actor=actor,
        credential=kind,  # type: ignore[arg-type]
        credential_hash=SecretStr("planted-hash"),
        source="ui",
        request_id="req_planted",
    )


class Egress:
    def __init__(self, status: int = 200, body: bytes = FEED, fail: Exception | None = None):
        self.status, self.body, self.fail = status, body, fail
        self.calls: list[tuple[TenantContext, OutboundRequest]] = []

    async def proxy_fetch(self, ctx: TenantContext, request: OutboundRequest) -> OutboundResponse:
        self.calls.append((ctx, request))
        if self.fail is not None:
            raise self.fail
        return OutboundResponse(status=self.status, headers={}, body=base64.b64encode(self.body))


def _rss(url: str = URL) -> WatcherSpec:
    return WatcherSpec(source="rss", url=url)


async def test_the_newest_item_by_published_is_the_sample_and_one_fetch_is_made() -> None:
    egress = Egress()
    fixed = datetime(2026, 11, 28, 9, 0, tzinfo=UTC)
    sample = await sample_watcher(egress, _ctx(), _rss(), now=lambda: fixed)
    assert sample.title == "Newest post"
    assert sample.item["item"]["guid"] == "newest"
    # Exactly the run input a poll gives that item: the wrapper names the source and key.
    assert sample.item["watcher"] == {"source": "rss", "item_key": sample.item_key}
    assert (sample.source, sample.fetched_at) == ("rss", fixed)
    ((ctx, request),) = egress.calls
    assert (request.method, request.url, request.route_kind) == ("GET", URL, "watcher")
    # Under the caller's own credential, never a borrowed one.
    assert ctx.credential == "session"
    assert request.injected_headers == {}


async def test_without_a_date_on_every_item_the_first_in_the_document_is_the_sample() -> None:
    sample = await sample_watcher(Egress(body=UNDATED), _ctx(), _rss())
    assert sample.title == "First"


@pytest.mark.parametrize(
    ("egress", "reason"),
    [
        (Egress(fail=ApiError("egress.unreachable", status=502)), "egress.unreachable"),
        (Egress(fail=ConnectionError("planted")), "egress.unreachable"),
        (Egress(fail=TimeoutError()), "timeout"),
        (Egress(status=404, body=b"gone"), "http_404"),
        (Egress(body=b"<html>not a feed</html>"), "source_unreadable"),
    ],
)
async def test_a_failed_fetch_is_sample_failed_with_its_reason(egress: Egress, reason: str) -> None:
    with pytest.raises(ApiError) as failed:
        await sample_watcher(egress, _ctx(), _rss())
    assert (failed.value.code, failed.value.status) == ("trigger.sample_failed", 502)
    assert failed.value.details == {"reason": reason}


async def test_a_url_a_watcher_may_not_hold_is_refused_like_a_refused_host() -> None:
    egress = Egress()
    with pytest.raises(ApiError) as failed:
        await sample_watcher(egress, _ctx(), _rss("http://127.0.0.1/feed.xml"))
    assert failed.value.details == {"reason": "egress.unreachable"}
    assert egress.calls == []


async def test_a_feed_with_no_item_is_sample_empty() -> None:
    body = b"<rss><channel><item><description>no identity</description></item></channel></rss>"
    with pytest.raises(ApiError) as empty:
        await sample_watcher(Egress(body=body), _ctx(), _rss())
    assert (empty.value.code, empty.value.status) == ("trigger.sample_empty", 422)


async def test_a_connector_watcher_is_unavailable_and_nothing_is_fetched() -> None:
    egress = Egress()
    spec = WatcherSpec(source=ConnectorWatcher(kind="gmail.new_message"), connection_id="con_p")
    with pytest.raises(ApiError) as refused:
        await sample_watcher(egress, _ctx(), spec)
    assert (refused.value.code, refused.value.status) == ("trigger.sample_unavailable", 422)
    assert egress.calls == []


def _service(egress: Egress | None) -> TriggerService:
    unused: Any = None
    return TriggerService(
        engine=unused,
        worker_engine=unused,
        identity=unused,
        vault=unused,
        orchestrator=unused,
        audit=unused,
        public_url="https://planted.invalid",
        egress=egress,
    )


@pytest.mark.parametrize("kind", ["session", "api_key", "run"])
async def test_the_service_samples_under_a_person_or_a_run(kind: str) -> None:
    egress = Egress()
    sample = await _service(egress).sample_watcher(_ctx(kind), _rss())
    assert sample.title == "Newest post"
    assert egress.calls[0][0].credential == kind


@pytest.mark.parametrize("kind", ["job", "delegation"])
async def test_the_service_refuses_any_other_kind_before_fetching(kind: str) -> None:
    egress = Egress()
    with pytest.raises(ApiError) as refused:
        await _service(egress).sample_watcher(_ctx(kind), _rss())
    assert refused.value.code == "auth.credential_kind_not_accepted"
    assert egress.calls == []


async def test_without_an_egress_the_service_says_unavailable_not_empty() -> None:
    with pytest.raises(ApiError) as refused:
        await _service(None).sample_watcher(_ctx(), _rss())
    assert (refused.value.code, refused.value.status) == ("platform.unavailable", 503)
