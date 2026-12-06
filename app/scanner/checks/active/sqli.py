"""Safe, bounded SQL injection indicator assessment (error signatures + low-impact diff)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.core.enums import Confidence, FindingCategory, ScanProfile, Severity, ValidationStatus
from app.core.exceptions import HttpClientSafetyError, ScopeViolationError
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding

# Specific database error signatures (never triggers on generic HTTP 500 alone).
_DB_ERROR_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SQLite", re.compile(r"SQLite(?:3)?::|sqlite3\.OperationalError|near \".*\": syntax error|unrecognized token:", re.IGNORECASE)),
    ("PostgreSQL", re.compile(r"PG::SyntaxError|PSQLException|ERROR:\s+syntax error at or near|unterminated quoted string", re.IGNORECASE)),
    ("MySQL / MariaDB", re.compile(r"You have an error in your SQL syntax|Warning:\s*mysqli?_|SQLSTATE\[42000\]", re.IGNORECASE)),
    ("Microsoft SQL Server", re.compile(r"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|Msg \d+, Level \d+", re.IGNORECASE)),
    ("Oracle DB", re.compile(r"ORA-\d{4,5}:|quoted string not properly terminated", re.IGNORECASE)),
)


def _replace_query_param(url: str, param: str, value: str) -> str:
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    updated = [(k, value if k == param else v) for k, v in pairs]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(updated), ""))


class SafeSQLiCheck(BaseCheck):
    """Assess SQL injection indicators using non-destructive probes and false-positive guards."""

    check_id = "active.sqli"
    name = "Safe SQL Injection Indicator Assessment"
    category = FindingCategory.SQL_INJECTION
    mode = "active"
    required_profiles = frozenset(
        {ScanProfile.SAFE_ACTIVE, ScanProfile.AUTHENTICATED_LAB, ScanProfile.CUSTOM}
    )
    request_budget = 24

    def run(self, context: CheckContext) -> list[RawFinding]:
        if not self.is_allowed_for_profile(context.profile):
            return []

        findings: list[RawFinding] = []
        allow_boolean_diff = bool(context.config_options.get("allow_boolean_sqli_diff", True))
        scanner_version = str(context.config_options.get("scanner_version", "0.1.0"))
        tested: set[tuple[str, str]] = set()

        for page in context.pages:
            if not page.query_params:
                continue
            for param_name, values in page.query_params.items():
                if context.remaining_budget_for_check(4) < 2:
                    return findings

                parsed = urlsplit(page.final_url)
                endpoint_key = (f"{parsed.scheme}://{parsed.netloc}{parsed.path}", param_name)
                if endpoint_key in tested:
                    continue
                tested.add(endpoint_key)

                orig_val = values[0] if values else "1"

                # 1. Baseline check (verify response is stable before comparing diffs).
                try:
                    base_1 = context.http_client.get(page.final_url)
                    base_2 = context.http_client.get(page.final_url)
                except (ScopeViolationError, HttpClientSafetyError):
                    continue

                baseline_stable = (
                    base_1.status_code == base_2.status_code
                    and abs(len(base_1.text) - len(base_2.text)) <= 40
                )

                # 2. Harmless syntax probe (single quote suffix, no extraction payloads).
                probe_url = _replace_query_param(page.final_url, param_name, f"{orig_val}'")
                try:
                    probe_resp = context.http_client.get(probe_url)
                except (ScopeViolationError, HttpClientSafetyError):
                    continue

                matched_db = ""
                matched_sig = ""
                for db_name, pattern in _DB_ERROR_SIGNATURES:
                    # Guard: only report if signature wasn't already present in clean baseline.
                    m = pattern.search(probe_resp.text)
                    if m and not pattern.search(base_1.text):
                        matched_db = db_name
                        matched_sig = m.group(0)[:140]
                        break

                if matched_db:
                    findings.append(
                        RawFinding(
                            check_id="active.sqli.error_signature",
                            title=f"SQL error signature triggered via '{param_name}' ({matched_db})",
                            category=FindingCategory.SQL_INJECTION,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=page.final_url,
                            parameter=param_name,
                            method="GET",
                            description=(
                                f"Appending a harmless quote character to parameter '{param_name}' "
                                f"elicited a specific {matched_db} parser error not seen in baseline responses."
                            ),
                            impact="Untrusted input appears to alter SQL query structure.",
                            remediation=(
                                "Use parameterized queries / prepared statements (never string concatenation) "
                                "and suppress raw database errors."
                            ),
                            evidence={
                                "endpoint": f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                                "parameter": param_name,
                                "method_category": "harmless_syntax_probe",
                                "baseline_status": base_1.status_code,
                                "probe_status": probe_resp.status_code,
                                "db_family": matched_db,
                                "safe_error_signature": matched_sig,
                                "timestamp": datetime.now(UTC).isoformat(),
                                "scanner_version": scanner_version,
                            },
                            cwe_id="CWE-89",
                        )
                    )
                    continue

                # 3. Low-impact boolean differential check (only if baseline stable & profile permits).
                if allow_boolean_diff and baseline_stable and context.remaining_budget_for_check(2) >= 2:
                    true_val = f"{orig_val}' AND '1'='1" if not orig_val.isdigit() else f"{orig_val} AND 1=1"
                    false_val = f"{orig_val}' AND '1'='2" if not orig_val.isdigit() else f"{orig_val} AND 1=2"
                    try:
                        true_resp = context.http_client.get(
                            _replace_query_param(page.final_url, param_name, true_val)
                        )
                        false_resp = context.http_client.get(
                            _replace_query_param(page.final_url, param_name, false_val)
                        )
                    except (ScopeViolationError, HttpClientSafetyError):
                        continue

                    len_diff_true_base = abs(len(true_resp.text) - len(base_1.text))
                    len_diff_true_false = abs(len(true_resp.text) - len(false_resp.text))

                    if (
                        true_resp.status_code == base_1.status_code
                        and true_resp.status_code < 500
                        and len_diff_true_base <= 60
                        and (false_resp.status_code != true_resp.status_code or len_diff_true_false >= 80)
                    ):
                        findings.append(
                            RawFinding(
                                check_id="active.sqli.boolean_differential",
                                title=f"Boolean differential behavior observed on '{param_name}'",
                                category=FindingCategory.SQL_INJECTION,
                                severity=Severity.HIGH,
                                confidence=Confidence.MEDIUM,
                                validation_status=ValidationStatus.POTENTIAL,
                                endpoint_url=page.final_url,
                                parameter=param_name,
                                method="GET",
                                description=(
                                    f"Tautology vs contradiction expressions on parameter '{param_name}' "
                                    "produced consistently divergent responses against a stable baseline."
                                ),
                                impact="Indicates potential SQL expression evaluation in query filtering.",
                                remediation=(
                                    "Validate and bind input parameters via prepared statements or ORM bindings."
                                ),
                                evidence={
                                    "endpoint": f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                                    "parameter": param_name,
                                    "method_category": "boolean_differential",
                                    "baseline_len": len(base_1.text),
                                    "true_len": len(true_resp.text),
                                    "false_len": len(false_resp.text),
                                    "true_status": true_resp.status_code,
                                    "false_status": false_resp.status_code,
                                    "comparison_summary": (
                                        f"baseline={len(base_1.text)}B, true={len(true_resp.text)}B, "
                                        f"false={len(false_resp.text)}B"
                                    ),
                                    "timestamp": datetime.now(UTC).isoformat(),
                                    "scanner_version": scanner_version,
                                },
                                cwe_id="CWE-89",
                            )
                        )

        return findings
