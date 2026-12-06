"""Passive technology fingerprinting with separate fingerprint confidence."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from app.core.enums import Confidence, FindingCategory, Severity, ValidationStatus
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding


@dataclass(frozen=True)
class TechFingerprint:
    """Detected technology indicator with independent fingerprint confidence."""

    name: str
    version: str
    confidence: str
    evidence_source: str
    raw_signal: str


_HEADER_TECH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("nginx", re.compile(r"nginx(?:/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?", re.IGNORECASE)),
    ("Apache HTTP Server", re.compile(r"Apache(?:/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?", re.IGNORECASE)),
    ("PHP", re.compile(r"PHP(?:/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?", re.IGNORECASE)),
    ("Werkzeug", re.compile(r"Werkzeug(?:/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?", re.IGNORECASE)),
    ("Python", re.compile(r"Python(?:/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?", re.IGNORECASE)),
    ("Express", re.compile(r"\bExpress\b", re.IGNORECASE)),
    ("Microsoft IIS", re.compile(r"Microsoft-IIS(?:/([0-9]+\.[0-9]+))?", re.IGNORECASE)),
    ("ASP.NET", re.compile(r"ASP\.NET(?:\s*([0-9]+\.[0-9]+))?", re.IGNORECASE)),
)

_COOKIE_TECH_HINTS: tuple[tuple[str, str], ...] = (
    ("phpsessid", "PHP"),
    ("jsessionid", "Java / Servlet Container"),
    ("asp.net_sessionid", "ASP.NET"),
    ("csrftoken", "Django"),
    ("rack.session", "Ruby / Rack"),
)

_HTML_TECH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("WordPress", re.compile(r"wp-content/|wp-includes/|content=[\"']WordPress\s*([0-9.]+)?", re.IGNORECASE)),
    ("jQuery", re.compile(r"jquery[-.]([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.js", re.IGNORECASE)),
    ("Bootstrap", re.compile(r"bootstrap[-.]([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)),
    ("React", re.compile(r"data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__|react\.production\.min\.js", re.IGNORECASE)),
    ("Flask", re.compile(r"Flask|Werkzeug", re.IGNORECASE)),
)


class TechnologyFingerprintCheck(BaseCheck):
    """Identify technologies/versions passively; never claims CVEs from banners alone."""

    check_id = "passive.tech_fingerprint"
    name = "Technology Fingerprinting"
    category = FindingCategory.TECHNOLOGY
    mode = "passive"
    request_budget = 0

    def run(self, context: CheckContext) -> list[RawFinding]:
        if not context.pages:
            return []

        detected: dict[tuple[str, str], TechFingerprint] = {}

        for page in context.pages[:15]:
            for hdr_name in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
                val = page.headers.get(hdr_name, "")
                if not val:
                    continue
                for tech_name, pattern in _HEADER_TECH_PATTERNS:
                    m = pattern.search(val)
                    if m:
                        version = m.group(1) if m.lastindex and m.group(1) else ""
                        conf = "medium" if version else "low"
                        detected[(tech_name, version)] = TechFingerprint(
                            name=tech_name,
                            version=version,
                            confidence=conf,
                            evidence_source=f"header:{hdr_name}",
                            raw_signal=val[:100],
                        )

            cookie_hdr = page.headers.get("set-cookie", "").lower()
            for cookie_key, tech_name in _COOKIE_TECH_HINTS:
                if cookie_key in cookie_hdr and not any(k[0] == tech_name for k in detected):
                    detected[(tech_name, "")] = TechFingerprint(
                        name=tech_name,
                        version="",
                        confidence="low",
                        evidence_source="cookie_name",
                        raw_signal=cookie_key,
                    )

            for tech_name, pattern in _HTML_TECH_PATTERNS:
                m = pattern.search(page.body_text[:10000])
                if m:
                    version = m.group(1) if m.lastindex and m.group(1) else ""
                    conf = "high" if version and ".js" in m.group(0).lower() else "medium"
                    detected[(tech_name, version)] = TechFingerprint(
                        name=tech_name,
                        version=version,
                        confidence=conf,
                        evidence_source="html_asset_or_meta",
                        raw_signal=m.group(0)[:100],
                    )

        tech_list = [asdict(item) for item in detected.values()]
        context.observations["technologies"] = tech_list

        findings: list[RawFinding] = []
        primary_url = context.pages[0].final_url
        for item in detected.values():
            label = f"{item.name} {item.version}".strip()
            findings.append(
                RawFinding(
                    check_id=f"passive.tech_fingerprint.{item.name.lower().replace(' ', '_').replace('/', '_')}",
                    title=f"Technology fingerprint observed: {label}",
                    category=FindingCategory.TECHNOLOGY,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence(item.confidence),
                    validation_status=ValidationStatus.INFORMATIONAL,
                    endpoint_url=primary_url,
                    description=(
                        f"Passive indicators suggest {label} via {item.evidence_source}. "
                        "Fingerprint observations are not vulnerability proof and never confirm a CVE alone."
                    ),
                    impact="Informational technology inventory for review and optional NVD enrichment.",
                    remediation="Ensure components are tracked in an SBOM and kept patched against vendor advisories.",
                    evidence={
                        "technology": item.name,
                        "version": item.version or "unspecified",
                        "fingerprint_confidence": item.confidence,
                        "evidence_source": item.evidence_source,
                        "signal": item.raw_signal,
                        "banner_only": True,
                    },
                )
            )
        return findings
