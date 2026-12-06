"""Passive CORS and safe OPTIONS HTTP method checks."""

from __future__ import annotations

from app.core.enums import Confidence, FindingCategory, Severity, ValidationStatus
from app.core.exceptions import HttpClientSafetyError, ScopeViolationError
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding


class CorsAndMethodsCheck(BaseCheck):
    """Assess CORS headers passively and check unnecessary HTTP methods via safe OPTIONS only."""

    check_id = "passive.cors_methods"
    name = "CORS & Safe OPTIONS Method Assessment"
    category = FindingCategory.CORS
    mode = "passive"
    request_budget = 2

    def run(self, context: CheckContext) -> list[RawFinding]:
        findings: list[RawFinding] = []
        if not context.pages:
            return findings

        primary = context.pages[0]

        for page in context.pages[:10]:
            acao = page.headers.get("access-control-allow-origin", "").strip()
            acac = page.headers.get("access-control-allow-credentials", "").strip().lower()
            if acao == "*" and acac == "true":
                findings.append(
                    RawFinding(
                        check_id="passive.cors.wildcard_with_credentials",
                        title="Permissive CORS policy with Access-Control-Allow-Credentials",
                        category=FindingCategory.CORS,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        validation_status=ValidationStatus.POTENTIAL,
                        endpoint_url=page.final_url,
                        description="Response sets Access-Control-Allow-Origin: * alongside Allow-Credentials: true.",
                        impact="Indicates misconfigured cross-origin trust policy.",
                        remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                        evidence={"acao": acao, "acac": acac},
                        cwe_id="CWE-942",
                    )
                )
            elif acao == "*":
                findings.append(
                    RawFinding(
                        check_id="passive.cors.wildcard_origin",
                        title="Wildcard Access-Control-Allow-Origin (*) observed",
                        category=FindingCategory.CORS,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        validation_status=ValidationStatus.INFORMATIONAL,
                        endpoint_url=page.final_url,
                        description="Endpoint returns Access-Control-Allow-Origin: * (safe only for public unauthenticated assets).",
                        impact="Any third-party origin can read unauthenticated responses via XHR/fetch.",
                        remediation="Verify whether this endpoint serves exclusively public non-sensitive data.",
                        evidence={"acao": acao},
                        cwe_id="CWE-942",
                    )
                )

        # Safe origin-reflection probe (1 GET with synthetic invalid origin) if budget allows.
        if context.remaining_budget_for_check(1) >= 1:
            test_origin = "https://untrusted-origin-check.invalid"
            try:
                resp = context.http_client.get(
                    primary.final_url, headers={"Origin": test_origin}
                )
                reflected_acao = resp.headers.get("access-control-allow-origin", "").strip()
                reflected_acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()
                if reflected_acao == test_origin:
                    findings.append(
                        RawFinding(
                            check_id="passive.cors.arbitrary_origin_reflection",
                            title="CORS reflects arbitrary untrusted Origin header",
                            category=FindingCategory.CORS,
                            severity=Severity.HIGH if reflected_acac == "true" else Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=primary.final_url,
                            description=(
                                "Sending an untrusted Origin header resulted in exact reflection "
                                "in Access-Control-Allow-Origin."
                            ),
                            impact="Arbitrary websites may be able to read responses cross-origin.",
                            remediation="Validate Origin against an exact server-side allowlist before echoing.",
                            evidence={
                                "sent_origin": test_origin,
                                "reflected_acao": reflected_acao,
                                "allow_credentials": reflected_acac or "absent",
                            },
                            cwe_id="CWE-942",
                        )
                    )
            except (ScopeViolationError, HttpClientSafetyError):
                pass

        # Safe OPTIONS-only HTTP method check.
        if context.remaining_budget_for_check(1) >= 1:
            try:
                opt_resp = context.http_client.options(primary.final_url)
                allow_hdr = opt_resp.headers.get("allow", "") or opt_resp.headers.get(
                    "access-control-allow-methods", ""
                )
                methods = {m.strip().upper() for m in allow_hdr.split(",") if m.strip()}
                risky = sorted(methods.intersection({"TRACE", "TRACK", "PUT", "DELETE", "CONNECT"}))
                if risky:
                    findings.append(
                        RawFinding(
                            check_id="passive.http_methods.unnecessary_methods",
                            title=f"Potentially unnecessary HTTP methods advertised ({', '.join(risky)})",
                            category=FindingCategory.HTTP_METHODS,
                            severity=Severity.LOW,
                            confidence=Confidence.MEDIUM,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=primary.final_url,
                            method="OPTIONS",
                            description=(
                                f"OPTIONS response advertised potentially unnecessary methods: {', '.join(risky)}. "
                                "No state-changing requests were sent."
                            ),
                            impact="Unused HTTP verbs increase attack surface if misconfigured.",
                            remediation="Disable unneeded HTTP methods such as TRACE/PUT/DELETE unless required by APIs.",
                            evidence={"allow_header": allow_hdr[:150], "risky_methods": risky},
                            cwe_id="CWE-749",
                        )
                    )
            except (ScopeViolationError, HttpClientSafetyError):
                pass

        return findings
