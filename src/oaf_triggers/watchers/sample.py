# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A watcher's sample: one fetch of its source, the newest item (OpenAgenticFramework#612, #614).

M08's test run of a feed-driven workflow, and "Run now" on a published one, both need "what would
this watcher hand a run right now", fetched once, **without** a firing, a run or a ``watcher_seen``
write. This is that fetch: the same ``OutboundRequest`` a poll makes (route kind ``watcher``,
through ``M10.proxy_fetch`` only), the same parser and caps, under the
caller's own credential -- the person who asked, or the assistant's run on their behalf.

**The newest item** is the one with the latest ``published`` when every item carries a parseable
one, else the first in the document. Its input is exactly what a poll gives that item's run
(``run_input``), so the run a sample starts reads the same fields a polled run does.

A connector watcher (``gmail.new_message``, ``imap.new_message``, ``github.new_issue``) answers
``trigger.sample_unavailable``: fetching one under a person's credential would use the connection's
secret outside a firing job. A watcher with a header secret is fetched without it (the secret is
injected only into a poll's job); a source that needs it answers ``http_401`` or ``http_403``.

Errors, both before anything is started: ``trigger.sample_failed`` (502, ``{reason}``: M10's
``egress.unreachable``, which covers a refused host and a silent one alike, ``http_<status>``,
``source_unreadable`` or ``timeout``) and ``trigger.sample_empty`` (422).
"""

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m10_runner import EGRESS_UNREACHABLE, OutboundRequest
from oaf_kernel.contracts.m11_triggers import ConnectorWatcher, TriggerSample, WatcherSpec
from oaf_kernel.errors import ApiError

from oaf_triggers.admin.addresses import check_watcher_url
from oaf_triggers.ports import EgressFetch
from oaf_triggers.watchers.http_poll import parse_items
from oaf_triggers.watchers.items import Item, SourceUnreadable, run_input
from oaf_triggers.watchers.rss import parse_feed

__all__ = ["ACCEPT", "newest", "sample_watcher"]

logger = logging.getLogger(__name__)

#: What a poll asks for, by source; the loop's own table.
ACCEPT = {
    "rss": "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8",
    "http_poll": "application/json",
}


def _failed(reason: str) -> ApiError:
    return ApiError("trigger.sample_failed", status=502, details={"reason": reason})


def _published(item: Item) -> datetime | None:
    value = item.data.get("published")
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    moment: datetime | None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            moment = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            return None
    if moment is None:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def newest(items: list[Item]) -> Item:
    """The item with the latest ``published`` when every item has a parseable one, else the first
    in the document. ``items`` is not empty."""
    dated = [(_published(item), n) for n, item in enumerate(items)]
    if all(moment is not None for moment, _ in dated):
        _, index = max((moment, n) for moment, n in dated if moment is not None)
        return items[index]
    return items[0]


async def sample_watcher(
    egress: EgressFetch,
    ctx: TenantContext,
    spec: WatcherSpec,
    *,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> TriggerSample:
    """One fetch of ``spec``'s source under ``ctx``; the newest item. Nothing is written."""
    if isinstance(spec.source, ConnectorWatcher) or spec.url is None:
        raise ApiError("trigger.sample_unavailable", status=422)
    source = str(spec.source)
    try:
        check_watcher_url(spec.url)
    except ApiError:
        # A URL a watcher may not hold is refused like a host the allowlist refuses: no oracle.
        raise _failed(EGRESS_UNREACHABLE) from None
    request = OutboundRequest(
        method="GET", url=spec.url, route_kind="watcher", headers={"accept": ACCEPT[source]}
    )
    try:
        answer = await egress.proxy_fetch(ctx, request)
    except TimeoutError:
        raise _failed("timeout") from None
    except ApiError as exc:
        logger.info("watcher sample refused: %s", exc.code)
        if exc.code in {"platform.timeout", "request.timeout"}:
            raise _failed("timeout") from None
        raise _failed(EGRESS_UNREACHABLE) from None
    except Exception as exc:  # noqa: BLE001 - unreachable, whatever the cause
        logger.info("watcher sample failed: %s", type(exc).__name__)
        raise _failed(EGRESS_UNREACHABLE) from None
    if not 200 <= answer.status < 300:
        raise _failed(f"http_{answer.status}")
    try:
        items = parse_feed(answer.body) if source == "rss" else parse_items(answer.body)
    except SourceUnreadable:
        raise _failed("source_unreadable") from None
    if not items:
        raise ApiError("trigger.sample_empty", status=422)
    item = newest(items)
    payload: dict[str, Any] | None = run_input(source, item)
    if payload is None:
        # Over the event payload limit: a poll would skip it, so it is no sample either.
        raise ApiError("trigger.sample_empty", status=422)
    title = item.data.get("title")
    return TriggerSample(
        item=payload,
        item_key=item.key,
        title=title if isinstance(title, str) else None,
        fetched_at=now(),
        source="rss" if source == "rss" else "http_poll",
    )
