"""Queue-based BFS crawler strictly bounded by ScopePolicy, depth, page, and time limits."""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from urllib.parse import urljoin

from app.core.exceptions import (
    BudgetExceededError,
    HttpClientSafetyError,
    ScanCancelledError,
    ScopeViolationError,
)
from app.core.scope import normalize_url
from app.core.security import sanitize_evidence
from app.scanner.crawler.models import CrawledPage, CrawlError, CrawlResult
from app.scanner.crawler.parser import (
    extract_query_params,
    parse_html_discovery,
    parse_robots_txt,
    parse_sitemap_xml,
)
from app.scanner.http_client import SafeHttpClient

ProgressCallback = Callable[[int, int, int, str], None]


class ScopeRestrictedCrawler:
    """BFS web discovery crawler that never submits forms and never leaves scope."""

    def __init__(
        self,
        http_client: SafeHttpClient,
        *,
        max_pages: int = 50,
        max_depth: int = 3,
        max_duration_seconds: float = 300.0,
        respect_robots_discovery: bool = True,
    ) -> None:
        self._http = http_client
        self._scope = http_client.scope_policy
        self._max_pages = max(1, max_pages)
        self._max_depth = max(0, max_depth)
        self._max_duration = max(1.0, max_duration_seconds)
        self._respect_robots = respect_robots_discovery

    def crawl(
        self,
        seed_url: str,
        *,
        progress_callback: ProgressCallback | None = None,
    ) -> CrawlResult:
        """Run BFS discovery starting from seed_url within configured limits."""
        result = CrawlResult()
        start_time = time.monotonic()

        # Normalize and validate seed before queuing.
        seed_norm, _, _, _ = normalize_url(seed_url)
        self._scope.validate_url(seed_norm, resolve_dns=True)

        queue: deque[tuple[str, int, str]] = deque([(seed_norm, 0, "seed")])
        seen: set[str] = {seed_norm}

        def _enqueue(raw_url: str, depth: int, source: str) -> None:
            if depth > self._max_depth:
                return
            try:
                norm_url, _, _, _ = normalize_url(raw_url)
            except ScopeViolationError:
                return
            if norm_url in seen:
                return
            if not self._scope.is_url_in_scope(norm_url, resolve_dns=False):
                return
            seen.add(norm_url)
            queue.append((norm_url, depth, source))

        # Passive discovery from robots.txt and sitemap.xml (politeness/discovery only).
        if self._respect_robots and len(result.pages) < self._max_pages:
            self._discover_robots_and_sitemap(seed_norm, result, _enqueue)

        while queue and len(result.pages) < self._max_pages:
            if self._http.is_cancelled():
                result.stopped_reason = "cancelled"
                raise ScanCancelledError("Crawl cancelled by operator.")
            if (time.monotonic() - start_time) > self._max_duration:
                result.stopped_reason = "time_limit_reached"
                break

            target_url, depth, source = queue.popleft()
            if progress_callback:
                progress_callback(
                    len(result.pages),
                    len(queue),
                    self._http.requests_sent,
                    target_url,
                )

            try:
                resp = self._http.get(target_url)
            except (ScanCancelledError, BudgetExceededError):
                result.stopped_reason = "budget_or_cancelled"
                raise
            except ScopeViolationError as exc:
                result.errors.append(
                    CrawlError(url=target_url, reason=str(exc), event_type="scope_blocked")
                )
                continue
            except HttpClientSafetyError as exc:
                result.errors.append(
                    CrawlError(url=target_url, reason=str(exc), event_type="http_error")
                )
                if "Auto-paused" in str(exc):
                    result.stopped_reason = "auto_paused_instability"
                    break
                continue

            # Deduplicate final URL after safe same-scope redirects.
            try:
                final_norm, _, _, _ = normalize_url(resp.final_url)
                seen.add(final_norm)
            except ScopeViolationError:
                final_norm = target_url

            content_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            is_html = "html" in content_type or content_type == ""

            links: tuple[str, ...] = ()
            forms = ()
            assets: tuple[str, ...] = ()
            if is_html:
                links, forms, assets = parse_html_discovery(resp.text, final_norm)

            sanitized_headers = sanitize_evidence(resp.headers, max_len=250)
            page = CrawledPage(
                url=target_url,
                normalized_url=final_norm,
                final_url=resp.final_url,
                status_code=resp.status_code,
                content_type=content_type,
                source=source,
                depth=depth,
                elapsed_ms=resp.elapsed_ms,
                headers=sanitized_headers if isinstance(sanitized_headers, dict) else {},
                body_text=resp.text if is_html else "",
                query_params=extract_query_params(final_norm),
                links=links,
                forms=forms,
                asset_urls=assets,
            )
            result.pages.append(page)

            if depth < self._max_depth:
                for link in links:
                    _enqueue(link, depth + 1, "link")
                for form in forms:
                    # Only discover GET form targets if needed — NEVER submit forms!
                    if form.method == "GET" and form.action:
                        _enqueue(form.action, depth + 1, "form_action")

        if progress_callback:
            progress_callback(
                len(result.pages),
                len(queue),
                self._http.requests_sent,
                seed_norm,
            )
        return result

    def _discover_robots_and_sitemap(
        self,
        seed_norm: str,
        result: CrawlResult,
        enqueue_fn: Callable[[str, int, str], None],
    ) -> None:
        robots_url = urljoin(seed_norm, "/robots.txt")
        if self._scope.is_url_in_scope(robots_url, resolve_dns=False):
            try:
                resp = self._http.get(robots_url)
                if resp.status_code == 200 and resp.text:
                    discovered, disallowed, sitemaps = parse_robots_txt(resp.text, seed_norm)
                    result.robots_disallowed.extend(disallowed)
                    result.sitemap_urls.extend(sitemaps)
                    for item in discovered[:25]:
                        enqueue_fn(item, 1, "robots")
                    for sm_url in sitemaps[:3]:
                        self._fetch_sitemap(sm_url, result, enqueue_fn)
            except (ScopeViolationError, HttpClientSafetyError):
                pass

        default_sitemap = urljoin(seed_norm, "/sitemap.xml")
        if default_sitemap not in result.sitemap_urls:
            self._fetch_sitemap(default_sitemap, result, enqueue_fn)

    def _fetch_sitemap(
        self,
        sitemap_url: str,
        result: CrawlResult,
        enqueue_fn: Callable[[str, int, str], None],
    ) -> None:
        if not self._scope.is_url_in_scope(sitemap_url, resolve_dns=False):
            return
        try:
            resp = self._http.get(sitemap_url)
            if resp.status_code == 200 and resp.text:
                locs = parse_sitemap_xml(resp.text, max_urls=50)
                for loc in locs:
                    enqueue_fn(loc, 1, "sitemap")
        except (ScopeViolationError, HttpClientSafetyError) as exc:
            result.errors.append(
                CrawlError(url=sitemap_url, reason=str(exc), event_type="sitemap_skipped")
            )
