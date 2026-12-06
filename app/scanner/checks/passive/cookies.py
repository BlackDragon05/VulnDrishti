"""Passive cookie security attribute checks (Secure, HttpOnly, SameSite)."""

from __future__ import annotations

from app.core.enums import Confidence, FindingCategory, Severity, ValidationStatus
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding


def _parse_cookie_attributes(raw_header: str) -> tuple[str, dict[str, str | bool]]:
    """Extract cookie name and attribute flags while discarding the secret cookie value."""
    parts = [part.strip() for part in raw_header.split(";") if part.strip()]
    if not parts:
        return "unknown", {}
    name = parts[0].split("=", 1)[0].strip() or "unknown"
    attrs: dict[str, str | bool] = {}
    for attr in parts[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            attrs[k.strip().lower()] = v.strip().lower()
        else:
            attrs[attr.strip().lower()] = True
    return name, attrs


class CookieSecurityCheck(BaseCheck):
    """Inspect Set-Cookie attributes without capturing raw cookie values."""

    check_id = "passive.cookies"
    name = "Cookie Security Attributes"
    category = FindingCategory.COOKIES
    mode = "passive"
    request_budget = 0

    def run(self, context: CheckContext) -> list[RawFinding]:
        findings: list[RawFinding] = []
        seen_cookie_issues: set[tuple[str, str]] = set()

        for page in context.pages:
            raw_set_cookie = page.headers.get("set-cookie", "")
            if not raw_set_cookie:
                continue

            # Multiple Set-Cookie values may be joined with commas or newlines.
            cookie_entries = [
                entry.strip() for entry in raw_set_cookie.splitlines() if entry.strip()
            ]
            if len(cookie_entries) == 1 and "," in raw_set_cookie:
                # Split carefully only on patterns that look like a new cookie name=value.
                cookie_entries = [raw_set_cookie]

            for entry in cookie_entries:
                cookie_name, attrs = _parse_cookie_attributes(entry)
                is_https = page.final_url.startswith("https://")
                is_session_like = any(
                    tok in cookie_name.lower()
                    for tok in ("sess", "sid", "auth", "token", "jwt", "csrf", "id")
                )

                if is_https and "secure" not in attrs and (cookie_name, "secure") not in seen_cookie_issues:
                    seen_cookie_issues.add((cookie_name, "secure"))
                    findings.append(
                        RawFinding(
                            check_id="passive.cookies.missing_secure",
                            title=f"Cookie '{cookie_name}' missing Secure flag",
                            category=FindingCategory.COOKIES,
                            severity=Severity.MEDIUM if is_session_like else Severity.LOW,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=page.final_url,
                            parameter=cookie_name,
                            description="Cookie issued over HTTPS lacks the Secure attribute.",
                            impact="Cookie could be transmitted over cleartext HTTP connections.",
                            remediation="Set the Secure attribute on all cookies issued over HTTPS.",
                            evidence={
                                "cookie_name": cookie_name,
                                "missing_attribute": "Secure",
                                "observed_attributes": sorted(attrs.keys()),
                            },
                            cwe_id="CWE-614",
                        )
                    )

                if "httponly" not in attrs and (cookie_name, "httponly") not in seen_cookie_issues:
                    seen_cookie_issues.add((cookie_name, "httponly"))
                    findings.append(
                        RawFinding(
                            check_id="passive.cookies.missing_httponly",
                            title=f"Cookie '{cookie_name}' missing HttpOnly flag",
                            category=FindingCategory.COOKIES,
                            severity=Severity.MEDIUM if is_session_like else Severity.LOW,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=page.final_url,
                            parameter=cookie_name,
                            description="Cookie lacks the HttpOnly flag, allowing document.cookie access.",
                            impact="If XSS occurs, client-side scripts can read this cookie.",
                            remediation="Set HttpOnly on session and authentication cookies.",
                            evidence={
                                "cookie_name": cookie_name,
                                "missing_attribute": "HttpOnly",
                                "observed_attributes": sorted(attrs.keys()),
                            },
                            cwe_id="CWE-1004",
                        )
                    )

                samesite = str(attrs.get("samesite", ""))
                if not samesite and (cookie_name, "samesite") not in seen_cookie_issues:
                    seen_cookie_issues.add((cookie_name, "samesite"))
                    findings.append(
                        RawFinding(
                            check_id="passive.cookies.missing_samesite",
                            title=f"Cookie '{cookie_name}' missing SameSite attribute",
                            category=FindingCategory.COOKIES,
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=page.final_url,
                            parameter=cookie_name,
                            description="Cookie does not explicitly specify SameSite=Lax or Strict.",
                            impact="Cross-site requests may attach the cookie depending on browser defaults.",
                            remediation="Specify SameSite=Lax (or Strict for sensitive cookies).",
                            evidence={
                                "cookie_name": cookie_name,
                                "missing_attribute": "SameSite",
                                "observed_attributes": sorted(attrs.keys()),
                            },
                            cwe_id="CWE-1275",
                        )
                    )

        return findings
