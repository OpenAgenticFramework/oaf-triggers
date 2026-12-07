# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The save-time check of a watcher's URL (contract M11 section 2 *Watcher*; rulings R8, R18).

**A watcher never fetches its URL directly.** Every poll of an outside address goes only through
``M10.proxy_fetch``, M10's egress proxy, which applies the operator's egress allowlist and the
address check at fetch time (contract M11 *Depends on*). The poller is oaf-triggers#3; this
slice only stores the row.

So this check is not the control, it is the early refusal: a URL that can only name the platform's
own network is refused when it is saved, rather than stored and refused on every poll. The host is
first normalised as a resolver reads it: lowercased, the trailing dot removed, internationalised
labels encoded to ASCII (IDNA). It then refuses

* a scheme other than ``http`` or ``https``, a missing host, credentials in the URL, and any
  ``%`` in the host part (percent-encoding or an IPv6 zone id);
* a host that is an IP literal (any form the C resolver accepts, so ``127.1``, ``0x7f.0.0.1`` and
  ``2130706433`` count, as do IPv4-mapped IPv6 addresses) in a private, loopback, link-local,
  reserved, multicast, unspecified or otherwise non-global range;
* a bare internal name: no dot, a known compose service name, or a name under ``localhost``,
  ``.local``, ``.internal``, ``.lan`` or ``.home.arpa``.

**Owed by the poller, not checkable here** (oaf-triggers#3, through ``proxy_fetch``): a public name
can resolve to an internal address, and can change between save and fetch. The fetch must resolve
once, check and pin the resolved address, follow no redirect without re-validating the new hop the
same way, and refuse anything the egress allowlist does not admit.
"""

import ipaddress
import socket
from urllib.parse import urlsplit

from oaf_kernel.errors import ApiError

__all__ = ["COMPOSE_SERVICES", "check_watcher_url"]

#: The service names the glue repository's compose file gives the platform's own containers.
COMPOSE_SERVICES = frozenset(
    {
        "api",
        "api-internal",
        "auth",
        "broker",
        "gateway",
        "minio",
        "orchestrator",
        "postgres",
        "redis",
        "runner",
        "triggers",
        "ui",
        "worker",
    }
)
_INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")


def _refuse() -> ApiError:
    return ApiError("request.validation", status=400, details={"field": "watcher.url"})


def _ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        # The forms the C resolver reads as IPv4 though ``ipaddress`` does not: 127.1, 0x7f.1, a
        # single decimal or hex number. A fetch would reach those addresses, so they count.
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except OSError:
        return None


def _internal_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or not ip.is_global
    )


def _normalised(host: str) -> str:
    """The host as a resolver sees it: lowercase, no trailing dot, internationalised labels in
    their ASCII (punycode) form, so ``ＬＯＣＡＬＨＯＳＴ`` and ``localhost.`` are checked as
    ``localhost``. A name IDNA cannot encode, or one that is empty after this, is refused."""
    host = host.rstrip(".").lower()
    if not host:
        raise _refuse()
    if host.startswith("[") or ":" in host:
        return host  # an IPv6 literal; urlsplit has already removed the brackets
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise _refuse() from None
    ascii_host = ascii_host.rstrip(".")
    if not ascii_host or not all(c.isalnum() or c in ".-" for c in ascii_host):
        raise _refuse()
    return ascii_host


def check_watcher_url(url: str) -> str:
    """``url`` unchanged, or ``request.validation`` on ``watcher.url``."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # noqa: B018 - raises ValueError for a port that is not a number
    except ValueError:
        raise _refuse() from None
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
        raise _refuse()
    if "%" in parts.netloc:
        # A percent-encoded host (``%31%32%37.0.0.1``) or an IPv6 zone id: a fetcher may decode
        # what this check would read literally, so neither is accepted in any form.
        raise _refuse()
    host = _normalised(host)
    ip = _ip_literal(host)
    if ip is not None:
        if _internal_ip(ip):
            raise _refuse()
        return url
    if "." not in host or host in COMPOSE_SERVICES or host == "localhost":
        raise _refuse()
    if host.endswith(_INTERNAL_SUFFIXES):
        raise _refuse()
    return url
