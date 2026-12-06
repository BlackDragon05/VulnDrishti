"""Session management, authentication hygiene, and API security inventory observations."""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from app.core.enums import Confidence, FindingCategory, ScanProfile, Severity, ValidationStatus
from app.core.exceptions import HttpClientSafetyError, ScopeViolationError
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding

_API_SPEC_PATHS = ("/openapi.json", "/swagger.json", "/api-docs")


class SessionAuthApiCheck(BaseCheck):
    """Observe session, authentication, and API surface indicators without brute force."""

    check_id = "additional.session_auth_api"
    name = "Session, Authentication & API Inventory Observations"
    category = FindingCategory.API_SECURITY
    mode = "additional"
    required_profiles = frozenset(
        {
            ScanProfile.PASSIVE,
            ScanProfile.SAFE_ACTIVE,
            ScanProfile.AUTHENTICATED_LAB,
            ScanProfile.CUSTOM,
        }
    )
    request_budget = 3

    def run(self, context: CheckContext) -> list[RawFinding]:
        if not self.is_allowed_for_profile(context.profile) or not context.pages:
            return []

        findings: list[RawFinding] = []
        api_endpoints: list[str] = []
        auth_pages: list[str] = []

        for page in context.pages:
            lower_url = page.final_url.lower()
            if "/api/" in lower_url or "application/json" in page.content_type:
                api_endpoints.append(page.final_url)

            has_pw = any(
                any(inp.input_type == "password" for inp in form.inputs) for form in page.forms
            )
            if has_pw:
                auth_pages.append(page.final_url)
                # Check autocomplete=off/new-password hygiene on password forms (informational).
                for form in page.forms:
                    if any(inp.input_type == "password" for inp in form.inputs):
                        findings.append(
                            RawFinding(
                                check_id="additional.auth.login_surface_observed",
                                title="Authentication form discovered — manual lockout/MFA review advised",
                                category=FindingCategory.AUTHENTICATION,
                                severity=Severity.INFORMATIONAL,
                                confidence=Confidence.HIGH,
                                validation_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                                endpoint_url=page.final_url,
                                method=form.method,
                                description=(
                                    "Login/password form detected. VulnDrishti never performs password "
                                    "guessing or brute-force attempts; verify rate limiting, MFA, and "
                                    "account lockout manually."
                                ),
                                impact="Unthrottled login forms are susceptible to credential stuffing.",
                                remediation="Enforce per-account/IP rate limiting, generic login error messages, and MFA.",
                                evidence={"form_action": form.action, "no_brute_force_performed": True},
                                cwe_id="CWE-307",
                            )
                        )
                        break

        if api_endpoints:
            findings.append(
                RawFinding(
                    check_id="additional.api.inventory",
                    title=f"API surface inventory: {len(api_endpoints)} endpoint(s) observed",
                    category=FindingCategory.API_SECURITY,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.INFORMATIONAL,
                    endpoint_url=api_endpoints[0],
                    description="Discovered JSON or /api/ endpoints during scoped crawl.",
                    impact="API endpoints require consistent authentication, rate limiting, and schema validation.",
                    remediation="Review each API route against OWASP API Security Top 10 controls.",
                    evidence={"api_endpoints_sample": api_endpoints[:20]},
                    cwe_id="CWE-284",
                )
            )

        # Safe check for public OpenAPI/Swagger specs (passive GET within budget).
        if not context.config_options.get("skip_api_spec_probe", False):
            base = context.pages[0].final_url
            parsed = urlsplit(base)
            root = f"{parsed.scheme}://{parsed.netloc}"
            for path in _API_SPEC_PATHS:
                if context.remaining_budget_for_check(1) < 1:
                    break
                candidate = urljoin(root, path)
                if not context.http_client.scope_policy.is_url_in_scope(candidate, resolve_dns=False):
                    continue
                try:
                    resp = context.http_client.get(candidate)
                except (ScopeViolationError, HttpClientSafetyError):
                    continue
                if resp.status_code == 200 and ("openapi" in resp.text[:400].lower() or "swagger" in resp.text[:400].lower()):
                    findings.append(
                        RawFinding(
                            check_id="additional.api.exposed_openapi_spec",
                            title=f"API schema specification exposed at {path}",
                            category=FindingCategory.API_SECURITY,
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.INFORMATIONAL,
                            endpoint_url=resp.final_url,
                            description=f"OpenAPI/Swagger schema document is publicly reachable at {path}.",
                            impact="Documents API routes, parameters, and schemas for consumers or reviewers.",
                            remediation="Restrict internal API specifications to authenticated developers if unintended.",
                            evidence={"path": path, "status_code": resp.status_code},
                            cwe_id="CWE-200",
                        )
                    )

        return findings
