"""Passive information disclosure, debug errors, directory listing, and cache checks."""

from __future__ import annotations

import re
from urllib.parse import urljoin

from app.core.enums import Confidence, FindingCategory, Severity, ValidationStatus
from app.core.exceptions import HttpClientSafetyError, ScopeViolationError
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding

_DIRECTORY_LISTING_PATTERNS = (
    re.compile(r"<title>\s*Index of /", re.IGNORECASE),
    re.compile(r"<h1>\s*Index of /", re.IGNORECASE),
    re.compile(r"\[To Parent Directory\]", re.IGNORECASE),
)

_DEBUG_STACKTRACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Python Traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("Werkzeug Debugger", re.compile(r"Werkzeug Debugger|__debugger__", re.IGNORECASE)),
    ("Django Debug Page", re.compile(r"You're seeing this error because you have.*DEBUG = True", re.IGNORECASE)),
    ("PHP Fatal/Warning", re.compile(r"Fatal error:\s+.+?\s+in\s+.+?\s+on line\s+\d+")),
    ("Java/Spring Stack Trace", re.compile(r"at\s+[a-zA-Z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\)")),
    ("ASP.NET Yellow Screen", re.compile(r"Server Error in '/' Application|System\.Web\.HttpException")),
)

_SENSITIVE_PAGE_HINTS = ("login", "signin", "account", "profile", "admin", "settings", "dashboard")

# Tiny, explicitly approved passive backup/config exposure checks (root-relative only).
_APPROVED_BACKUP_PATHS: tuple[tuple[str, str], ...] = (
    ("/.env", "APP_KEY|SECRET_KEY|DB_PASSWORD|DATABASE_URL"),
    ("/.git/HEAD", r"^ref:\s+refs/"),
    ("/robots.txt.bak", r"User-agent:"),
    ("/config.php.bak", r"<\?php"),
)


class InformationDisclosureCheck(BaseCheck):
    """Detect banners, directory listings, debug traces, sensitive cache-control, and tiny approved exposures."""

    check_id = "passive.disclosure"
    name = "Information Disclosure & Exposure Indicators"
    category = FindingCategory.INFORMATION_DISCLOSURE
    mode = "passive"
    request_budget = 4

    def run(self, context: CheckContext) -> list[RawFinding]:
        findings: list[RawFinding] = []
        if not context.pages:
            return findings

        seen_banners: set[str] = set()
        for page in context.pages:
            # 1. Verbose server/tech disclosure banners (never Confirmed from banner alone).
            for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
                val = page.headers.get(hdr, "").strip()
                if val and any(ch.isdigit() for ch in val) and f"{hdr}:{val}" not in seen_banners:
                    seen_banners.add(f"{hdr}:{val}")
                    findings.append(
                        RawFinding(
                            check_id="passive.disclosure.verbose_banner",
                            title=f"Verbose software version disclosed in {hdr} header",
                            category=FindingCategory.INFORMATION_DISCLOSURE,
                            severity=Severity.INFORMATIONAL,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.INFORMATIONAL,
                            endpoint_url=page.final_url,
                            description=(
                                f"Header '{hdr}' exposes component details ({val[:80]}). "
                                "Banners alone do not confirm exploitability."
                            ),
                            impact="Helps attackers map software versions without active probing.",
                            remediation=f"Configure the server/framework to suppress or generalize the '{hdr}' header.",
                            evidence={
                                "header": hdr,
                                "value": val[:100],
                                "banner_only": True,
                            },
                            cwe_id="CWE-200",
                        )
                    )

            # 2. Directory listing indicators.
            if any(pat.search(page.body_text) for pat in _DIRECTORY_LISTING_PATTERNS):
                findings.append(
                    RawFinding(
                        check_id="passive.disclosure.directory_listing",
                        title="Directory listing appears enabled",
                        category=FindingCategory.INFORMATION_DISCLOSURE,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        validation_status=ValidationStatus.POTENTIAL,
                        endpoint_url=page.final_url,
                        description="Response body contains web server directory index markers.",
                        impact="May expose unlinked backup files, scripts, or internal directory layout.",
                        remediation="Disable directory indexing (e.g., Options -Indexes / autoindex off).",
                        evidence={"indicator": "Index of / marker observed"},
                        cwe_id="CWE-548",
                    )
                )

            # 3. Debug pages / stack-trace indicators.
            for label, pat in _DEBUG_STACKTRACE_PATTERNS:
                match = pat.search(page.body_text)
                if match:
                    findings.append(
                        RawFinding(
                            check_id="passive.disclosure.debug_stacktrace",
                            title=f"Debug or stack-trace indicator detected ({label})",
                            category=FindingCategory.INFORMATION_DISCLOSURE,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.MEDIUM,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=page.final_url,
                            description=(
                                f"Page response includes a {label} error/debug signature. "
                                "Error text alone does not confirm injection or remote code execution."
                            ),
                            impact="Exposes internal file paths, framework details, or runtime state.",
                            remediation="Disable debug mode in production and render generic error pages.",
                            evidence={
                                "signature": label,
                                "snippet": match.group(0)[:180],
                                "generic_error_only": True,
                            },
                            cwe_id="CWE-209",
                        )
                    )
                    break

            # 4. Cache-Control on pages that look sensitive.
            lower_url = page.final_url.lower()
            has_password_form = any(
                any(i.input_type == "password" for i in f.inputs) for f in page.forms
            )
            if has_password_form or any(hint in lower_url for hint in _SENSITIVE_PAGE_HINTS):
                cc = page.headers.get("cache-control", "").lower()
                if "no-store" not in cc:
                    findings.append(
                        RawFinding(
                            check_id="passive.disclosure.cache_control_sensitive",
                            title="Sensitive page missing Cache-Control: no-store",
                            category=FindingCategory.INFORMATION_DISCLOSURE,
                            severity=Severity.LOW,
                            confidence=Confidence.MEDIUM,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=page.final_url,
                            description=(
                                "A page appearing to handle authentication or account data lacks "
                                "Cache-Control: no-store."
                            ),
                            impact="Shared browsers or intermediary caches could retain sensitive views.",
                            remediation="Set Cache-Control: no-store, private on authenticated/sensitive pages.",
                            evidence={"cache_control": cc or "absent"},
                            cwe_id="CWE-525",
                        )
                    )

        # 5. Tiny, explicitly approved exposed backup/config path check (capped at 4 requests).
        if not context.config_options.get("skip_approved_backup_probe", False):
            base = context.pages[0].final_url
            for path, sig_pattern in _APPROVED_BACKUP_PATHS:
                if context.remaining_budget_for_check(1) < 1:
                    break
                candidate = urljoin(base, path)
                if not context.http_client.scope_policy.is_url_in_scope(candidate, resolve_dns=False):
                    continue
                try:
                    resp = context.http_client.get(candidate)
                except (ScopeViolationError, HttpClientSafetyError):
                    continue
                if resp.status_code == 200 and re.search(sig_pattern, resp.text[:500], re.IGNORECASE):
                    findings.append(
                        RawFinding(
                            check_id="passive.disclosure.exposed_config_file",
                            title=f"Sensitive configuration/backup indicator exposed at {path}",
                            category=FindingCategory.INFORMATION_DISCLOSURE,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            endpoint_url=resp.final_url,
                            description=(
                                f"Approved baseline check observed HTTP 200 and expected file markers at {path}. "
                                "File contents are intentionally redacted."
                            ),
                            impact="Exposed environment or VCS metadata can reveal application structure or secrets.",
                            remediation="Remove backup/VCS/env files from the web root and block access at the web server.",
                            evidence={
                                "path": path,
                                "status_code": resp.status_code,
                                "content_redacted": True,
                            },
                            cwe_id="CWE-538",
                        )
                    )

        return findings
