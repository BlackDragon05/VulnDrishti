"""Safe open-redirect assessment restricted strictly to same-scope destination probes."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from app.core.enums import Confidence, FindingCategory, ScanProfile, Severity, ValidationStatus
from app.core.exceptions import HttpClientSafetyError, ScopeViolationError
from app.scanner.checks.base import BaseCheck, CheckContext, RawFinding
from app.scanner.crawler.parser import extract_query_params

_REDIRECT_PARAM_HINTS = frozenset(
    {
        "next",
        "redirect",
        "redirect_url",
        "redirect_uri",
        "return",
        "return_to",
        "returnto",
        "goto",
        "url",
        "dest",
        "destination",
        "target",
        "continue",
    }
)


def _with_param(url: str, key: str, value: str) -> str:
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    updated = [(k, value if k == key else v) for k, v in pairs]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(updated), ""))


class OpenRedirectCheck(BaseCheck):
    """Inspect redirect parameters using controlled same-scope redirect targets only."""

    check_id = "additional.open_redirect"
    name = "Open Redirect Indicator Assessment"
    category = FindingCategory.OPEN_REDIRECT
    mode = "additional"
    required_profiles = frozenset(
        {ScanProfile.SAFE_ACTIVE, ScanProfile.AUTHENTICATED_LAB, ScanProfile.CUSTOM}
    )
    request_budget = 8

    def run(self, context: CheckContext) -> list[RawFinding]:
        if not self.is_allowed_for_profile(context.profile):
            return []

        findings: list[RawFinding] = []
        seen: set[tuple[str, str]] = set()

        for page in context.pages:
            # Redirect endpoints often redirect away from page.url; inspect both page.url and final_url.
            candidate_urls = [page.final_url]
            if page.url and page.url != page.final_url:
                candidate_urls.insert(0, page.url)

            for source_url in candidate_urls:
                parsed = urlsplit(source_url)
                base_ep = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                qparams = extract_query_params(source_url)

                for param_name in qparams:
                    if param_name.lower() not in _REDIRECT_PARAM_HINTS:
                        continue
                    if (base_ep, param_name) in seen:
                        continue
                    seen.add((base_ep, param_name))

                    if context.remaining_budget_for_check(1) < 1:
                        return findings

                    # Controlled same-scope destination marker (never points off-scope).
                    controlled_same_scope = urljoin(source_url, "/__vd_redirect_probe")
                    probe_url = _with_param(source_url, param_name, controlled_same_scope)
                    try:
                        resp = context.http_client.get(probe_url)
                    except (ScopeViolationError, HttpClientSafetyError):
                        continue

                    if controlled_same_scope in resp.redirect_chain or resp.final_url.endswith(
                        "/__vd_redirect_probe"
                    ):
                        findings.append(
                            RawFinding(
                                check_id="additional.open_redirect.unvalidated_param",
                                title=f"Unvalidated redirect behavior via '{param_name}'",
                                category=FindingCategory.OPEN_REDIRECT,
                                severity=Severity.MEDIUM,
                                confidence=Confidence.MEDIUM,
                                validation_status=ValidationStatus.POTENTIAL,
                                endpoint_url=source_url,
                                parameter=param_name,
                                method="GET",
                                description=(
                                    f"Supplying a controlled same-scope marker URL to '{param_name}' "
                                    "caused the application to redirect to the supplied destination."
                                ),
                                impact="If external URLs are accepted, attackers can abuse domain trust for phishing.",
                                remediation="Restrict redirects to relative paths or an explicit allowlist of trusted hosts.",
                                evidence={
                                    "parameter": param_name,
                                    "controlled_destination": controlled_same_scope,
                                    "final_url": resp.final_url,
                                    "same_scope_only": True,
                                },
                                cwe_id="CWE-601",
                            )
                        )

        return findings
