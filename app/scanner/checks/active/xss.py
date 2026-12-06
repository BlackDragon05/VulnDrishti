"""Safe reflected XSS context analysis and static DOM XSS indicator detection."""

from __future__ import annotations

import html
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.core.enums import Confidence, FindingCategory, ScanProfile, Severity, ValidationStatus
from app.core.exceptions import HttpClientSafetyError, ScopeViolationError
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding

# Harmless unique marker with syntactic characters (never executes JS or exfiltrates data).
_XSS_MARKER_BASE = "vdXss79Probe"
_XSS_CONTEXT_PROBE = f"{_XSS_MARKER_BASE}\"'><"

_DOM_SOURCE_RE = re.compile(
    r"(location\.search|location\.hash|location\.href|document\.URL|document\.referrer|window\.name)"
)
_DOM_SINK_RE = re.compile(
    r"(\.innerHTML\s*=|\.outerHTML\s*=|document\.write(?:ln)?\s*\(|insertAdjacentHTML\s*\()"
)


def _set_param(url: str, param: str, val: str) -> str:
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    updated = [(k, val if k == param else v) for k, v in pairs]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(updated), ""))


def _classify_reflection_context(body: str, marker: str) -> tuple[str, bool]:
    """Analyze reflection context and encoding to separate reflection from executability."""
    idx = body.find(marker)
    if idx == -1:
        return "none", False

    window = body[max(0, idx - 120) : min(len(body), idx + len(marker) + 120)]
    lower_before = body[max(0, idx - 300) : idx].lower()

    # Check if inside <script>...</script>.
    last_script_open = lower_before.rfind("<script")
    last_script_close = lower_before.rfind("</script")
    if last_script_open != -1 and last_script_open > last_script_close:
        unencoded_quotes = ('"' in marker and f'{_XSS_MARKER_BASE}"' in window) or (
            "'" in marker and f"{_XSS_MARKER_BASE}'" in window
        )
        return "script_context", unencoded_quotes

    # Check if inside an HTML tag attribute (e.g., <input value="...marker...">).
    last_lt = window[: idx - max(0, idx - 120)].rfind("<")
    last_gt = window[: idx - max(0, idx - 120)].rfind(">")
    if last_lt > last_gt:
        attr_breakout = f'{_XSS_MARKER_BASE}"' in window or f"{_XSS_MARKER_BASE}'" in window
        return "html_attribute", attr_breakout

    # HTML body context: check whether '<' or '>' survived unencoded.
    raw_angle = f"{_XSS_MARKER_BASE}\"'><" in window or f"{_XSS_MARKER_BASE}<" in window or ">" in window[
        window.find(_XSS_MARKER_BASE) : window.find(_XSS_MARKER_BASE) + len(_XSS_MARKER_BASE) + 6
    ]
    escaped_present = html.escape(_XSS_CONTEXT_PROBE) in body or "&lt;" in window or "&quot;" in window
    if raw_angle and not escaped_present:
        return "html_body", True

    return "html_body_encoded", False


class SafeReflectedXSSCheck(BaseCheck):
    """Detect parameter reflection, classify output context/encoding, and flag static DOM hints."""

    check_id = "active.xss"
    name = "Safe Reflected XSS & Static DOM Analysis"
    category = FindingCategory.XSS
    mode = "active"
    required_profiles = frozenset(
        {ScanProfile.SAFE_ACTIVE, ScanProfile.AUTHENTICATED_LAB, ScanProfile.CUSTOM}
    )
    request_budget = 20

    def run(self, context: CheckContext) -> list[RawFinding]:
        if not self.is_allowed_for_profile(context.profile):
            return []

        findings: list[RawFinding] = []
        tested: set[tuple[str, str]] = set()

        for page in context.pages:
            # 1. Static DOM XSS indicator scan (0 extra requests).
            src_match = _DOM_SOURCE_RE.search(page.body_text)
            sink_match = _DOM_SINK_RE.search(page.body_text)
            if src_match and sink_match:
                findings.append(
                    RawFinding(
                        check_id="active.xss.static_dom_indicator",
                        title="Static DOM XSS source-to-sink pattern observed",
                        category=FindingCategory.XSS,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.LOW,
                        validation_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                        endpoint_url=page.final_url,
                        description=(
                            "Static script inspection observed both a client-side URL/DOM source "
                            f"({src_match.group(1)}) and a DOM sink ({sink_match.group(1).strip()}) "
                            "on the same page. Dataflow reachability is not proven statically."
                        ),
                        impact="If untrusted URL fragments/params reach unsafe DOM sinks, DOM XSS may occur.",
                        remediation="Use textContent instead of innerHTML/document.write and sanitize dynamic DOM HTML.",
                        evidence={
                            "source_pattern": src_match.group(1),
                            "sink_pattern": sink_match.group(1).strip(),
                            "analysis_type": "static_indicator",
                        },
                        cwe_id="CWE-79",
                    )
                )

            if not page.query_params:
                continue

            parsed = urlsplit(page.final_url)
            base_ep = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

            for param_name in page.query_params:
                if context.remaining_budget_for_check(1) < 1:
                    return findings
                if (base_ep, param_name) in tested:
                    continue
                tested.add((base_ep, param_name))

                probe_url = _set_param(page.final_url, param_name, _XSS_CONTEXT_PROBE)
                try:
                    resp = context.http_client.get(probe_url)
                except (ScopeViolationError, HttpClientSafetyError):
                    continue

                if "html" not in resp.headers.get("content-type", "text/html").lower():
                    continue

                if _XSS_MARKER_BASE not in resp.text:
                    continue

                ctx_name, potentially_executable = _classify_reflection_context(
                    resp.text, _XSS_MARKER_BASE
                )

                if potentially_executable:
                    findings.append(
                        RawFinding(
                            check_id="active.xss.reflected_unencoded",
                            title=f"Unencoded reflection in {ctx_name} via '{param_name}'",
                            category=FindingCategory.XSS,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=page.final_url,
                            parameter=param_name,
                            method="GET",
                            description=(
                                f"A harmless unique marker reflected inside {ctx_name} without full "
                                "contextual escaping of quotes/angle brackets. Potentially executable "
                                "subject to CSP and browser parsing."
                            ),
                            impact="Unencoded reflection can allow arbitrary JavaScript execution in victim browsers.",
                            remediation=(
                                "Apply context-aware output encoding (HTML body, attribute, JS string, URL) "
                                "and enforce a strict Content-Security-Policy."
                            ),
                            evidence={
                                "parameter": param_name,
                                "context": ctx_name,
                                "potentially_executable": True,
                                "probe_marker": _XSS_MARKER_BASE,
                                "csp_present": "content-security-policy" in resp.headers,
                            },
                            cwe_id="CWE-79",
                        )
                    )
                else:
                    findings.append(
                        RawFinding(
                            check_id="active.xss.reflected_encoded",
                            title=f"Input reflection observed (encoded/non-executable) on '{param_name}'",
                            category=FindingCategory.XSS,
                            severity=Severity.INFORMATIONAL,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.INFORMATIONAL,
                            endpoint_url=page.final_url,
                            parameter=param_name,
                            method="GET",
                            description=(
                                f"Parameter '{param_name}' reflected into {ctx_name}, but special characters "
                                "appeared encoded or bounded. Reflection alone is not proof of XSS."
                            ),
                            impact="Low direct risk while contextual encoding holds; verify edge cases manually.",
                            remediation="Maintain strict contextual escaping across all template renderers.",
                            evidence={
                                "parameter": param_name,
                                "context": ctx_name,
                                "potentially_executable": False,
                                "probe_marker": _XSS_MARKER_BASE,
                            },
                            cwe_id="CWE-79",
                        )
                    )

        return findings
