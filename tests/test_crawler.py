"""Phase 4 tests: scope-restricted crawler, passive discovery, and form non-submission."""

from __future__ import annotations

import httpx
import pytest
from app.core.enums import ScopeMode
from app.core.scope import ScopePolicy
from app.scanner.crawler import ScopeRestrictedCrawler
from app.scanner.http_client import SafeHttpClient
from tests.conftest import build_lab_mock_transport


@pytest.mark.integration
def test_crawler_discovers_in_scope_pages_and_skips_offsite_links_and_redirects():
    policy = ScopePolicy.from_base_url(
        "http://127.0.0.1:5050/",
        scope_mode=ScopeMode.LOCAL_LAB,
        local_lab_allowlist=["127.0.0.1"],
        dns_resolver=lambda _h, _p: ["127.0.0.1"],
    )
    transport = build_lab_mock_transport()

    with SafeHttpClient(policy, rate_limit_rps=100.0, transport=transport) as client:
        crawler = ScopeRestrictedCrawler(client, max_pages=20, max_depth=2)
        result = crawler.crawl("http://127.0.0.1:5050/")

    crawled_urls = {p.normalized_url for p in result.pages}
    assert "http://127.0.0.1:5050/" in crawled_urls
    assert "http://127.0.0.1:5050/search?q=hello" in crawled_urls
    assert "http://127.0.0.1:5050/item?id=1" in crawled_urls  # discovered from sitemap.xml
    assert "http://127.0.0.1:5050/profile" in crawled_urls

    # Excluded /logout and external links must never appear in crawled pages.
    assert not any("evil-external" in u for u in crawled_urls)
    assert not any("/logout" in u for u in crawled_urls)
    assert not any("attacker.example.com" in u for u in crawled_urls)
    assert any(err.event_type == "scope_blocked" for err in result.errors)

    # Verify form metadata was captured passively without submitting POST forms.
    profile_page = next(p for p in result.pages if p.normalized_url.endswith("/profile"))
    assert len(profile_page.forms) == 1
    assert profile_page.forms[0].method == "POST"
    assert profile_page.forms[0].inputs[0].name == "bio"


def test_crawler_never_submits_forms_and_respects_page_limit():
    seen_methods: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen_methods.append(req.method)
        return httpx.Response(
            200,
            text='<form method="post" action="/submit"><input name="secret"></form>'
            '<a href="/p1">1</a><a href="/p2">2</a><a href="/p3">3</a>',
            headers={"Content-Type": "text/html"},
        )

    policy = ScopePolicy.from_base_url(
        "http://127.0.0.1:5050/",
        scope_mode=ScopeMode.LOCAL_LAB,
        local_lab_allowlist=["127.0.0.1"],
        dns_resolver=lambda _h, _p: ["127.0.0.1"],
    )
    with SafeHttpClient(policy, rate_limit_rps=100.0, transport=httpx.MockTransport(handler)) as client:
        crawler = ScopeRestrictedCrawler(
            client, max_pages=2, max_depth=2, respect_robots_discovery=False
        )
        result = crawler.crawl("http://127.0.0.1:5050/")

    assert len(result.pages) == 2
    assert all(m == "GET" for m in seen_methods)
