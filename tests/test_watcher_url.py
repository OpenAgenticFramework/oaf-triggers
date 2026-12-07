# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The save-time refusal of a watcher URL that can only name the platform's own network.

The fetch itself goes only through ``M10.proxy_fetch`` (R8, R18), which checks the resolved
address at fetch time; this is the early refusal ``oaf_triggers.admin.addresses`` describes.
"""

import pytest
from oaf_kernel.errors import ApiError

from oaf_triggers.admin.addresses import COMPOSE_SERVICES, check_watcher_url

REFUSED = {
    # scheme, host, credentials
    "not http": "file:///etc/passwd",
    "ftp": "ftp://example.com/feed",
    "no host": "https:///feed",
    "credentials": "https://user:pw@example.com/",
    "bad port": "https://example.com:http/",
    # IP literals, by range
    "loopback": "http://127.0.0.1/",
    "loopback v6": "http://[::1]/",
    "private 10": "http://10.1.2.3/",
    "private 172": "http://172.16.0.9/",
    "private 192": "http://192.168.1.1/",
    "link-local metadata": "http://169.254.169.254/latest/meta-data/",
    "link-local v6": "http://[fe80::1]/",
    "unique local v6": "http://[fd00::1]/",
    "unspecified": "http://0.0.0.0/",
    "unspecified v6": "http://[::]/",
    "multicast": "http://224.0.0.1/",
    "reserved": "http://240.0.0.1/",
    "broadcast": "http://255.255.255.255/",
    "shared address space": "http://100.64.0.1/",
    "documentation": "http://192.0.2.10/",
    "ipv4-mapped loopback": "http://[::ffff:127.0.0.1]/",
    # forms the C resolver reads as an address
    "short form": "http://127.1/",
    "hex form": "http://0x7f.0.0.1/",
    "decimal form": "http://2130706433/",
    # bare internal names
    "no dot": "http://intranet/",
    "localhost": "http://localhost:8000/",
    "under localhost": "http://api.localhost/",
    "mdns": "http://printer.local/",
    "internal suffix": "http://metadata.google.internal/",
    "lan": "http://nas.lan/",
    "home.arpa": "http://router.home.arpa/",
    "trailing dot": "http://postgres./",
    # percent-encoding and normalisation
    "percent-encoded address": "http://%31%32%37.0.0.1/",
    "percent-encoded name": "http://local%68ost/",
    "percent-encoded dot": "http://example%2ecom/",
    "ipv6 zone id": "http://[fe80::1%25eth0]/",
    "uppercase with trailing dot": "http://LOCALHOST./",
    "fullwidth localhost": "http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/",
    "fullwidth digits": "http://\uff11\uff12\uff17.0.0.1/",
    "internationalised internal": "http://b\u00fccher.internal/",
    "label too long for idna": "http://" + "a" * 64 + ".com/",
    "underscore after idna": "http://bad_host.example/",
}


@pytest.mark.parametrize("url", REFUSED.values(), ids=REFUSED.keys())
def test_an_internal_or_malformed_url_is_refused(url: str) -> None:
    with pytest.raises(ApiError) as refused:
        check_watcher_url(url)
    assert refused.value.code == "request.validation"
    assert refused.value.details == {"field": "watcher.url"}


@pytest.mark.parametrize("service", sorted(COMPOSE_SERVICES))
def test_every_compose_service_name_is_refused(service: str) -> None:
    with pytest.raises(ApiError):
        check_watcher_url(f"http://{service}:9000/internal/m01/v1/authorize")


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/feed.xml",
        "http://news.example.org:8080/rss",
        "https://93.184.216.34/feed",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/feed",
        "https://api.example.com/v1/items",
        "https://b\u00fccher.example/feed",
        "https://EXAMPLE.com./feed",
    ],
)
def test_a_public_address_is_kept_as_given(url: str) -> None:
    assert check_watcher_url(url) == url
