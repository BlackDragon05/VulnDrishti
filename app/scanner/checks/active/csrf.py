"""Safe CSRF assessment based on passive form, token, and SameSite cookie inspection."""

from __future__ import annotations

from app.core.enums import Confidence, FindingCategory, ScanProfile, Severity, ValidationStatus
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding

_CSRF_TOKEN_FIELD_HINTS = (
    "csrf",
    "xsrf",
    "_token",
    "authenticity_token",
    "requestverificationtoken",
    "anti_csrf",
    "nonce",
)


class SafeCSRFCheck(BaseCheck):
    """Assess state-changing HTML forms for missing CSRF defenses without submitting forms."""

    check_id = "active.csrf"
    name = "CSRF Defense Assessment"
    category = FindingCategory.CSRF
    mode = "active"
    required_profiles = frozenset(
        {ScanProfile.SAFE_ACTIVE, ScanProfile.AUTHENTICATED_LAB, ScanProfile.CUSTOM}
    )
    request_budget = 0

    def run(self, context: CheckContext) -> list[RawFinding]:
        if not self.is_allowed_for_profile(context.profile):
            return []

        findings: list[RawFinding] = []
        seen_actions: set[str] = set()

        for page in context.pages:
            set_cookie = page.headers.get("set-cookie", "").lower()
            has_strict_or_lax = "samesite=strict" in set_cookie or "samesite=lax" in set_cookie

            for form in page.forms:
                if form.method not in {"POST", "PUT", "DELETE", "PATCH"}:
                    continue
                action_key = f"{form.method}:{form.action}"
                if action_key in seen_actions:
                    continue
                seen_actions.add(action_key)

                has_csrf_field = any(
                    any(hint in inp.name.lower() for hint in _CSRF_TOKEN_FIELD_HINTS)
                    for inp in form.inputs
                )
                if not has_csrf_field:
                    findings.append(
                        RawFinding(
                            check_id="active.csrf.missing_form_token",
                            title=f"State-changing {form.method} form lacks visible anti-CSRF token",
                            category=FindingCategory.CSRF,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.MEDIUM,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=page.final_url,
                            method=form.method,
                            description=(
                                f"Form submitting to {form.action} via {form.method} does not include "
                                "a recognizable hidden anti-CSRF token field. VulnDrishti never submits "
                                "state-changing forms; black-box inspection cannot verify server-side "
                                "Origin/Referer checks or custom header enforcement."
                            ),
                            impact="If session cookies lack SameSite protection and no Origin check exists, cross-site state changes may be possible.",
                            remediation=(
                                "Include unpredictable per-session/per-request CSRF tokens (synchronizer token pattern), "
                                "enforce SameSite=Lax/Strict on session cookies, and validate Origin/Referer headers."
                            ),
                            evidence={
                                "form_action": form.action,
                                "form_method": form.method,
                                "input_names": [i.name for i in form.inputs[:15]],
                                "samesite_observed_on_page": has_strict_or_lax,
                                "limitations": (
                                    "Black-box passive form inspection only; custom JS headers or server-side "
                                    "Origin/Referer validation require manual verification."
                                ),
                            },
                            cwe_id="CWE-352",
                        )
                    )

        return findings
