"""Passive HTML, robots.txt, and sitemap.xml parsers using BeautifulSoup."""

from __future__ import annotations

from urllib.parse import parse_qs, urljoin, urlsplit

from bs4 import BeautifulSoup
from defusedxml import ElementTree as DefusedET

from app.scanner.crawler.models import DiscoveredForm, FormInput


def extract_query_params(url: str) -> dict[str, tuple[str, ...]]:
    """Extract query parameter names and sample values from a URL."""
    parsed = urlsplit(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    return {k: tuple(v[:5]) for k, v in qs.items() if k}


def parse_html_discovery(
    html_text: str,
    base_url: str,
) -> tuple[tuple[str, ...], tuple[DiscoveredForm, ...], tuple[str, ...]]:
    """Extract links, form metadata (never submitted), and asset URLs from HTML."""
    if not html_text:
        return (), (), ()

    soup = BeautifulSoup(html_text, "html.parser")

    links: list[str] = []
    seen_links: set[str] = set()

    def _add_link(raw_ref: str | None) -> None:
        if not raw_ref:
            return
        candidate = raw_ref.strip()
        if not candidate or candidate.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            return
        resolved = urljoin(base_url, candidate)
        if resolved not in seen_links:
            seen_links.add(resolved)
            links.append(resolved)

    for tag in soup.find_all("a", href=True):
        _add_link(str(tag.get("href", "")))
    for tag in soup.find_all("area", href=True):
        _add_link(str(tag.get("href", "")))
    for tag in soup.find_all(["iframe", "frame"], src=True):
        _add_link(str(tag.get("src", "")))

    assets: list[str] = []
    seen_assets: set[str] = set()

    def _add_asset(raw_ref: str | None) -> None:
        if not raw_ref:
            return
        candidate = raw_ref.strip()
        if not candidate or candidate.startswith(("data:", "javascript:")):
            return
        resolved = urljoin(base_url, candidate)
        if resolved not in seen_assets:
            seen_assets.add(resolved)
            assets.append(resolved)

    for tag in soup.find_all("script", src=True):
        _add_asset(str(tag.get("src", "")))
    for tag in soup.find_all("link", href=True):
        _add_asset(str(tag.get("href", "")))
    for tag in soup.find_all("img", src=True):
        _add_asset(str(tag.get("src", "")))

    forms: list[DiscoveredForm] = []
    for form_tag in soup.find_all("form"):
        raw_action = str(form_tag.get("action") or "").strip()
        action_url = urljoin(base_url, raw_action) if raw_action else base_url
        method = str(form_tag.get("method") or "GET").strip().upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            method = "GET"
        enctype = str(form_tag.get("enctype") or "application/x-www-form-urlencoded").strip()

        inputs: list[FormInput] = []
        for field_tag in form_tag.find_all(["input", "select", "textarea"]):
            name = str(field_tag.get("name") or "").strip()
            if not name:
                continue
            tag_name = field_tag.name.lower()
            input_type = (
                str(field_tag.get("type") or "text").strip().lower()
                if tag_name == "input"
                else tag_name
            )
            has_val = bool(field_tag.get("value"))
            inputs.append(
                FormInput(
                    name=name,
                    input_type=input_type,
                    required=field_tag.has_attr("required"),
                    has_default_value=has_val,
                )
            )
        forms.append(
            DiscoveredForm(
                action=action_url,
                method=method,
                enctype=enctype,
                inputs=tuple(inputs),
            )
        )

    return tuple(links), tuple(forms), tuple(assets)


def parse_robots_txt(robots_text: str, base_url: str) -> tuple[list[str], list[str], list[str]]:
    """Parse robots.txt passively into (discovered_paths, disallowed_paths, sitemap_urls)."""
    discovered: list[str] = []
    disallowed: list[str] = []
    sitemaps: list[str] = []

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        directive, value = line.split(":", 1)
        key = directive.strip().lower()
        val = value.strip()
        if not val:
            continue
        if key == "disallow":
            disallowed.append(val)
            if "*" not in val and val.startswith("/"):
                discovered.append(urljoin(base_url, val))
        elif key == "allow":
            if "*" not in val and val.startswith("/"):
                discovered.append(urljoin(base_url, val))
        elif key == "sitemap":
            sitemaps.append(val)

    return discovered, disallowed, sitemaps


def parse_sitemap_xml(xml_text: str, *, max_urls: int = 100) -> list[str]:
    """Parse sitemap XML safely (stdlib ElementTree without entity expansion) for <loc> URLs."""
    if not xml_text or "<" not in xml_text:
        return []
    # Reject DTD/ENTITY declarations defensively.
    lowered = xml_text[:1000].lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        return []

    try:
        root = DefusedET.fromstring(xml_text)
    except Exception:
        return []

    urls: list[str] = []
    for elem in root.iter():
        if elem.tag.lower().endswith("loc") and elem.text:
            loc = elem.text.strip()
            if loc:
                urls.append(loc)
            if len(urls) >= max_urls:
                break
    return urls
