"""Crawler data structures."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class FormInput:
    """Metadata for an HTML form input control (values excluded to avoid leaking secrets)."""

    name: str
    input_type: str = "text"
    required: bool = False
    has_default_value: bool = False


@dataclass(frozen=True)
class DiscoveredForm:
    """HTML form extracted passively without ever submitting it."""

    action: str
    method: str
    enctype: str
    inputs: tuple[FormInput, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class CrawledPage:
    """Normalized page representation captured during discovery."""

    url: str
    normalized_url: str
    final_url: str
    status_code: int
    content_type: str
    source: str
    depth: int
    elapsed_ms: float
    headers: dict[str, str]
    body_text: str
    query_params: dict[str, tuple[str, ...]]
    links: tuple[str, ...]
    forms: tuple[DiscoveredForm, ...]
    asset_urls: tuple[str, ...] = field(default_factory=tuple)


@dataclass
class CrawlError:
    """Non-fatal error encountered while crawling a specific URL."""

    url: str
    reason: str
    event_type: str = "crawl_error"


@dataclass
class CrawlResult:
    """Aggregate output of a scope-restricted crawl run."""

    pages: list[CrawledPage] = field(default_factory=list)
    errors: list[CrawlError] = field(default_factory=list)
    robots_disallowed: list[str] = field(default_factory=list)
    sitemap_urls: list[str] = field(default_factory=list)
    stopped_reason: str = "completed"
