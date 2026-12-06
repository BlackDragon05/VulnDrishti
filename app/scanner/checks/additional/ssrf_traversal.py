"""Static indicators & strictly bounded lab checks for SSRF, path traversal, and file uploads."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.core.enums import (
    Confidence,
    FindingCategory,
    ScanProfile,
    ScopeMode,
    Severity,
    ValidationStatus,
)
from app.core.exceptions import HttpClientSafetyError, ScopeViolationError
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding

_SSRF_PARAM_HINTS = frozenset({"url", "webhook", "callback", "fetch", "feed", "src", "uri", "endpoint", "proxy"})
_TRAVERSAL_PARAM_HINTS = frozenset({"file", "path", "template", "page", "doc", "include", "view", "download"})
_CMD_PARAM_HINTS = frozenset({"cmd", "exec", "command", "ping", "host", "ip", "shell"})


class SSRFTraversalAndInputHintsCheck(BaseCheck):
    """Identify SSRF/traversal/upload surfaces safely; never target internal networks or sensitive OS files."""

    check_id = "additional.ssrf_traversal"
    name = "SSRF, Path Traversal & Input Surface Indicators"
    category = FindingCategory.INPUT_VALIDATION
    mode = "additional"
    required_profiles = frozenset(
        {ScanProfile.SAFE_ACTIVE, ScanProfile.AUTHENTICATED_LAB, ScanProfile.CUSTOM}
    )
    request_budget = 6

    def run(self, context: CheckContext) -> list[RawFinding]:
        if not self.is_allowed_for_profile(context.profile):
            return []

        findings: list[RawFinding] = []
        scope_mode = context.http_client.scope_policy.scope_mode
        local_mock_callback = str(context.config_options.get("local_mock_callback_url") or "")

        for page in context.pages:
            # 1. File upload surface review (never uploads files automatically).
            for form in page.forms:
                if any(inp.input_type == "file" for inp in form.inputs):
                    findings.append(
                        RawFinding(
                            check_id="additional.input.file_upload_surface",
                            title="File upload form detected — manual validation review recommended",
                            category=FindingCategory.INPUT_VALIDATION,
                            severity=Severity.INFORMATIONAL,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                            endpoint_url=page.final_url,
                            method=form.method,
                            description=(
                                "Multipart/file upload input observed. VulnDrishti never uploads files; "
                                "verify extension/MIME allowlists, random filenames, and isolated storage."
                            ),
                            impact="Unrestricted file upload can lead to stored XSS or server-side code execution.",
                            remediation="Validate MIME/magic bytes, enforce strict extension allowlists, and store outside web root.",
                            evidence={"form_action": form.action, "has_file_input": True},
                            cwe_id="CWE-434",
                        )
                    )

            for param_name, values in page.query_params.items():
                low_param = param_name.lower()

                # 2. SSRF parameter indicators (+ optional local mock callback if explicitly in scope).
                if low_param in _SSRF_PARAM_HINTS:
                    if (
                        local_mock_callback
                        and context.http_client.scope_policy.is_url_in_scope(
                            local_mock_callback, resolve_dns=False
                        )
                        and context.remaining_budget_for_check(1) >= 1
                    ):
                        parsed = urlsplit(page.final_url)
                        pairs = parse_qsl(parsed.query, keep_blank_values=True)
                        updated = [(k, local_mock_callback if k == param_name else v) for k, v in pairs]
                        probe = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(updated), ""))
                        try:
                            resp = context.http_client.get(probe)
                            if "vulndrishti-mock-callback" in resp.text.lower():
                                findings.append(
                                    RawFinding(
                                        check_id="additional.ssrf.local_mock_callback",
                                        title=f"Server-side fetch confirmed via local mock callback on '{param_name}'",
                                        category=FindingCategory.SSRF,
                                        severity=Severity.HIGH,
                                        confidence=Confidence.HIGH,
                                        validation_status=ValidationStatus.POTENTIAL,
                                        endpoint_url=page.final_url,
                                        parameter=param_name,
                                        description="Server fetched the operator-controlled local mock callback URL.",
                                        impact="Unvalidated server-side URL fetching can expose internal services.",
                                        remediation="Validate destination hostnames/IPs against an explicit allowlist and block private ranges.",
                                        evidence={"parameter": param_name, "mock_callback": local_mock_callback},
                                        cwe_id="CWE-918",
                                    )
                                )
                                continue
                        except (ScopeViolationError, HttpClientSafetyError):
                            pass

                    findings.append(
                        RawFinding(
                            check_id="additional.ssrf.static_indicator",
                            title=f"URL-accepting parameter '{param_name}' — SSRF review advised",
                            category=FindingCategory.SSRF,
                            severity=Severity.LOW,
                            confidence=Confidence.LOW,
                            validation_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                            endpoint_url=page.final_url,
                            parameter=param_name,
                            description=(
                                f"Parameter '{param_name}' suggests URL/webhook input. VulnDrishti never probes "
                                "cloud metadata or internal networks."
                            ),
                            impact="If server fetches user-supplied URLs without IP/scheme filtering, SSRF may occur.",
                            remediation="Allowlist permitted domains/schemes and validate resolved IPs server-side.",
                            evidence={"parameter": param_name, "sample_value_present": bool(values)},
                            cwe_id="CWE-918",
                        )
                    )

                # 3. Path traversal canonicalization indicator (LOCAL_LAB benign marker only, never sensitive files).
                if low_param in _TRAVERSAL_PARAM_HINTS:
                    if (
                        scope_mode == ScopeMode.LOCAL_LAB
                        and context.config_options.get("enable_lab_traversal_check", False)
                        and context.remaining_budget_for_check(1) >= 1
                    ):
                        parsed = urlsplit(page.final_url)
                        pairs = parse_qsl(parsed.query, keep_blank_values=True)
                        # Strictly benign relative marker — NEVER requests /etc/passwd or win.ini.
                        marker = "../__vulndrishti_nonexistent_marker.txt"
                        updated = [(k, marker if k == param_name else v) for k, v in pairs]
                        probe = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(updated), ""))
                        try:
                            resp = context.http_client.get(probe)
                            if "canonical" in resp.text.lower() or "traversal_lab_marker" in resp.text.lower():
                                findings.append(
                                    RawFinding(
                                        check_id="additional.path_traversal.lab_canonicalization",
                                        title=f"Path traversal canonicalization issue on '{param_name}' (lab fixture)",
                                        category=FindingCategory.PATH_TRAVERSAL,
                                        severity=Severity.HIGH,
                                        confidence=Confidence.MEDIUM,
                                        validation_status=ValidationStatus.POTENTIAL,
                                        endpoint_url=page.final_url,
                                        parameter=param_name,
                                        description="Benign relative traversal marker triggered path-resolution indicator in local lab.",
                                        impact="Improper path normalization can expose unauthorized files.",
                                        remediation="Resolve canonical paths and ensure they remain within the intended base directory.",
                                        evidence={"parameter": param_name, "benign_marker": marker},
                                        cwe_id="CWE-22",
                                    )
                                )
                                continue
                        except (ScopeViolationError, HttpClientSafetyError):
                            pass

                    findings.append(
                        RawFinding(
                            check_id="additional.path_traversal.static_indicator",
                            title=f"File/path parameter '{param_name}' — canonicalization review advised",
                            category=FindingCategory.PATH_TRAVERSAL,
                            severity=Severity.LOW,
                            confidence=Confidence.LOW,
                            validation_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                            endpoint_url=page.final_url,
                            parameter=param_name,
                            description="Parameter name suggests filesystem or template lookup.",
                            impact="Improper path validation may enable directory traversal.",
                            remediation="Map user keys to safe allowlisted filenames rather than raw paths.",
                            evidence={"parameter": param_name},
                            cwe_id="CWE-22",
                        )
                    )

                # 4. Command/host parameter static indicator (never sends OS command payloads).
                if low_param in _CMD_PARAM_HINTS:
                    findings.append(
                        RawFinding(
                            check_id="additional.input.command_surface_indicator",
                            title=f"Command/host-style parameter '{param_name}' — manual review advised",
                            category=FindingCategory.INPUT_VALIDATION,
                            severity=Severity.LOW,
                            confidence=Confidence.LOW,
                            validation_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                            endpoint_url=page.final_url,
                            parameter=param_name,
                            description=(
                                f"Parameter '{param_name}' resembles a host/command input. VulnDrishti never "
                                "sends OS command injection payloads."
                            ),
                            impact="Passing untrusted input to shell APIs causes command injection.",
                            remediation="Avoid shell invocation; use parameterized library APIs and strict allowlists.",
                            evidence={"parameter": param_name},
                            cwe_id="CWE-78",
                        )
                    )

        return findings
