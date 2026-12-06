"""Passive security header checks (CSP, HSTS, XCTO, XFO, Referrer, Permissions)."""

from __future__ import annotations

from app.core.enums import Confidence, FindingCategory, Severity, ValidationStatus
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding


class SecurityHeadersCheck(BaseCheck):
    """Assess missing or weak HTTP security response headers."""

    check_id = "passive.security_headers"
    name = "Security Headers Assessment"
    category = FindingCategory.SECURITY_HEADERS
    mode = "passive"
    request_budget = 0

    def run(self, context: CheckContext) -> list[RawFinding]:
        findings: list[RawFinding] = []
        if not context.pages:
            return findings

        # Inspect HTML pages first; fall back to primary crawled page.
        html_pages = [p for p in context.pages if "html" in p.content_type or p.content_type == ""]
        target_page = html_pages[0] if html_pages else context.pages[0]
        headers = {k.lower(): v for k, v in target_page.headers.items()}
        url = target_page.final_url

        csp = headers.get("content-security-policy", "")
        if not csp:
            findings.append(
                RawFinding(
                    check_id="passive.security_headers.missing_csp",
                    title="Missing Content-Security-Policy (CSP) header",
                    category=FindingCategory.SECURITY_HEADERS,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.POTENTIAL,
                    endpoint_url=url,
                    description=(
                        "The response does not define a Content-Security-Policy header, "
                        "reducing defense-in-depth against script injection and data injection."
                    ),
                    impact="Increases blast radius if an XSS or script-injection flaw exists.",
                    remediation=(
                        "Define a restrictive Content-Security-Policy header such as "
                        "default-src 'self'; object-src 'none'; base-uri 'self'."
                    ),
                    evidence={
                        "header": "content-security-policy",
                        "observed": "absent",
                        "missing_header_only": True,
                    },
                    cwe_id="CWE-693",
                )
            )
        elif "'unsafe-inline'" in csp.lower() or "'unsafe-eval'" in csp.lower():
            findings.append(
                RawFinding(
                    check_id="passive.security_headers.weak_csp",
                    title="Weak Content-Security-Policy directives detected",
                    category=FindingCategory.SECURITY_HEADERS,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.POTENTIAL,
                    endpoint_url=url,
                    description=(
                        "The Content-Security-Policy permits 'unsafe-inline' or 'unsafe-eval', "
                        "weakening XSS mitigation."
                    ),
                    impact="Reduces CSP effectiveness against inline or dynamic script execution.",
                    remediation="Replace 'unsafe-inline' and 'unsafe-eval' with nonces or hashes.",
                    evidence={
                        "header": "content-security-policy",
                        "observed_snippet": csp[:220],
                        "missing_header_only": True,
                    },
                    cwe_id="CWE-693",
                )
            )

        if url.startswith("https://") and "strict-transport-security" not in headers:
            findings.append(
                RawFinding(
                    check_id="passive.security_headers.missing_hsts",
                    title="Missing Strict-Transport-Security (HSTS) header",
                    category=FindingCategory.SECURITY_HEADERS,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.POTENTIAL,
                    endpoint_url=url,
                    description=(
                        "HTTPS response omits Strict-Transport-Security, leaving clients exposed "
                        "to SSL-stripping on initial plain-HTTP requests."
                    ),
                    impact="Users may be downgraded to unencrypted HTTP on untrusted networks.",
                    remediation=(
                        "Add Strict-Transport-Security: max-age=31536000; includeSubDomains."
                    ),
                    evidence={
                        "header": "strict-transport-security",
                        "observed": "absent",
                        "missing_header_only": True,
                    },
                    cwe_id="CWE-319",
                )
            )

        xcto = headers.get("x-content-type-options", "").lower()
        if "nosniff" not in xcto:
            findings.append(
                RawFinding(
                    check_id="passive.security_headers.missing_xcto",
                    title="Missing or invalid X-Content-Type-Options header",
                    category=FindingCategory.SECURITY_HEADERS,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.POTENTIAL,
                    endpoint_url=url,
                    description=(
                        "Response does not set X-Content-Type-Options: nosniff."
                    ),
                    impact="Browsers may MIME-sniff responses into executable content types.",
                    remediation="Send X-Content-Type-Options: nosniff on all HTTP responses.",
                    evidence={
                        "header": "x-content-type-options",
                        "observed": xcto or "absent",
                        "missing_header_only": True,
                    },
                    cwe_id="CWE-16",
                )
            )

        has_frame_ancestors = "frame-ancestors" in csp.lower()
        if "x-frame-options" not in headers and not has_frame_ancestors:
            findings.append(
                RawFinding(
                    check_id="passive.security_headers.missing_clickjacking_protection",
                    title="Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
                    category=FindingCategory.SECURITY_HEADERS,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.POTENTIAL,
                    endpoint_url=url,
                    description=(
                        "Neither X-Frame-Options nor CSP frame-ancestors is configured."
                    ),
                    impact="Pages may be embedded in external frames for clickjacking attacks.",
                    remediation=(
                        "Configure CSP frame-ancestors 'self' (or 'none') and X-Frame-Options: DENY."
                    ),
                    evidence={
                        "headers_checked": ["x-frame-options", "content-security-policy"],
                        "observed": "absent",
                        "missing_header_only": True,
                    },
                    cwe_id="CWE-1021",
                )
            )

        if "referrer-policy" not in headers:
            findings.append(
                RawFinding(
                    check_id="passive.security_headers.missing_referrer_policy",
                    title="Missing Referrer-Policy header",
                    category=FindingCategory.SECURITY_HEADERS,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.INFORMATIONAL,
                    endpoint_url=url,
                    description="Referrer-Policy header is not set.",
                    impact="Full URL paths or query parameters could leak via Referer headers.",
                    remediation="Set Referrer-Policy: strict-origin-when-cross-origin.",
                    evidence={
                        "header": "referrer-policy",
                        "observed": "absent",
                        "missing_header_only": True,
                    },
                    cwe_id="CWE-200",
                )
            )

        if "permissions-policy" not in headers:
            findings.append(
                RawFinding(
                    check_id="passive.security_headers.missing_permissions_policy",
                    title="Missing Permissions-Policy header",
                    category=FindingCategory.SECURITY_HEADERS,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.INFORMATIONAL,
                    endpoint_url=url,
                    description="Permissions-Policy header is not set.",
                    impact="Browser features (camera, geolocation, mic) are not explicitly restricted.",
                    remediation=(
                        "Set a minimal Permissions-Policy disabling unused browser APIs."
                    ),
                    evidence={
                        "header": "permissions-policy",
                        "observed": "absent",
                        "missing_header_only": True,
                    },
                    cwe_id="CWE-693",
                )
            )

        return findings
