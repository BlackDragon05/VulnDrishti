"""Passive WAF/CDN likelihood observation (strictly non-evasive)."""

from __future__ import annotations

from app.core.enums import Confidence, FindingCategory, Severity, ValidationStatus
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding

_WAF_CDN_SIGNATURES: tuple[tuple[str, str, str, str], ...] = (
    ("Cloudflare", "cf-ray", "", "header:cf-ray"),
    ("Cloudflare", "server", "cloudflare", "header:server"),
    ("AWS CloudFront / WAF", "x-amz-cf-id", "", "header:x-amz-cf-id"),
    ("AWS WAF", "x-amzn-waf-action", "", "header:x-amzn-waf-action"),
    ("Akamai", "x-akamai-transformed", "", "header:x-akamai-transformed"),
    ("Sucuri WAF", "x-sucuri-id", "", "header:x-sucuri-id"),
    ("Fastly CDN", "x-served-by", "cache-", "header:x-served-by"),
)


class WafCdnObservationCheck(BaseCheck):
    """Observe WAF/CDN presence purely as informational telemetry (never attempts evasion)."""

    check_id = "passive.waf_cdn"
    name = "WAF / CDN Observation"
    category = FindingCategory.WAF_CDN
    mode = "passive"
    request_budget = 0

    def run(self, context: CheckContext) -> list[RawFinding]:
        if not context.pages:
            return []

        detected: dict[str, list[str]] = {}
        for page in context.pages[:5]:
            for vendor, hdr, needle, signal in _WAF_CDN_SIGNATURES:
                val = page.headers.get(hdr, "").lower()
                if val and (not needle or needle in val):
                    detected.setdefault(vendor, [])
                    if signal not in detected[vendor]:
                        detected[vendor].append(signal)

        findings: list[RawFinding] = []
        primary_url = context.pages[0].final_url
        for vendor, signals in detected.items():
            conf = Confidence.HIGH if len(signals) >= 2 else Confidence.MEDIUM
            findings.append(
                RawFinding(
                    check_id=f"passive.waf_cdn.{vendor.lower().replace(' ', '_').replace('/', '_')}",
                    title=f"WAF/CDN edge layer likely present: {vendor}",
                    category=FindingCategory.WAF_CDN,
                    severity=Severity.INFORMATIONAL,
                    confidence=conf,
                    validation_status=ValidationStatus.INFORMATIONAL,
                    endpoint_url=primary_url,
                    description=(
                        f"Passive response headers suggest {vendor} is in front of the target. "
                        "VulnDrishti records this strictly as an observation and never performs WAF evasion."
                    ),
                    impact="Edge WAF/CDN behavior can influence rate limiting or cached headers.",
                    remediation="No action required; ensure origin servers also enforce security controls directly.",
                    evidence={"vendor": vendor, "signals": signals, "banner_only": True},
                )
            )
        return findings
