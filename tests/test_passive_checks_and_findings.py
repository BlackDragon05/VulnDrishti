"""Phase 5 tests: passive checks, normalization, deduplication, guardrails, and priority model."""

from __future__ import annotations

import httpx
from app.core.enums import Confidence, FindingCategory, ScanProfile, ScopeMode, Severity, ValidationStatus
from app.core.scope import ScopePolicy
from app.scanner.checks.base import CheckContext, RawFinding
from app.scanner.checks.passive import (
    CookieSecurityCheck,
    CorsAndMethodsCheck,
    InformationDisclosureCheck,
    SecurityHeadersCheck,
    TechnologyFingerprintCheck,
    TransportAndTLSCheck,
    WafCdnObservationCheck,
)
from app.scanner.crawler.models import CrawledPage, CrawlResult, DiscoveredForm, FormInput
from app.scanner.findings import FindingNormalizer
from app.scanner.http_client import SafeHttpClient


def _make_context(pages: list[CrawledPage], transport: httpx.MockTransport | None = None) -> CheckContext:
    policy = ScopePolicy.from_base_url(
        "https://app.example.com/",
        scope_mode=ScopeMode.AUTHORIZED_REMOTE,
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
    )
    http_client = SafeHttpClient(
        policy,
        rate_limit_rps=100.0,
        transport=transport or httpx.MockTransport(lambda _r: httpx.Response(200, text="ok")),
    )
    return CheckContext(
        target_url="https://app.example.com/",
        profile=ScanProfile.PASSIVE,
        http_client=http_client,
        crawl_result=CrawlResult(pages=pages),
        pages=pages,
        config_options={"skip_tls_socket_check": True, "skip_approved_backup_probe": True},
    )


def test_passive_checks_detect_headers_cookies_banners_cors_and_tech():
    page = CrawledPage(
        url="https://app.example.com/login",
        normalized_url="https://app.example.com/login",
        final_url="https://app.example.com/login",
        status_code=200,
        content_type="text/html",
        source="seed",
        depth=0,
        elapsed_ms=12.0,
        headers={
            "server": "nginx/1.24.0",
            "set-cookie": "sessionid=SECRET_COOKIE_VALUE_DO_NOT_LEAK; Path=/",
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
            "cf-ray": "123456-SJC",
        },
        body_text=(
            '<html><script src="http://cdn.example.com/app.js"></script>'
            '<script src="/jquery-3.5.1.min.js"></script>'
            '<form method="post" action="http://app.example.com/auth"><input type="password" name="pw"></form>'
            "Traceback (most recent call last):</html>"
        ),
        query_params={},
        links=(),
        forms=(
            DiscoveredForm(
                action="http://app.example.com/auth",
                method="POST",
                enctype="application/x-www-form-urlencoded",
                inputs=(FormInput(name="pw", input_type="password"),),
            ),
        ),
        asset_urls=("http://cdn.example.com/app.js",),
    )

    def mock_handler(req: httpx.Request) -> httpx.Response:
        if req.method == "OPTIONS":
            return httpx.Response(200, headers={"Allow": "GET, POST, TRACE"})
        return httpx.Response(200, text="ok")

    ctx = _make_context([page], transport=httpx.MockTransport(mock_handler))
    raw: list[RawFinding] = []
    for chk in (
        SecurityHeadersCheck(),
        TransportAndTLSCheck(),
        CookieSecurityCheck(),
        InformationDisclosureCheck(),
        CorsAndMethodsCheck(),
        WafCdnObservationCheck(),
        TechnologyFingerprintCheck(),
    ):
        raw.extend(chk.run(ctx))
    ctx.http_client.close()

    check_ids = {f.check_id for f in raw}
    assert "passive.security_headers.missing_csp" in check_ids
    assert "passive.security_headers.missing_hsts" in check_ids
    assert "passive.cookies.missing_secure" in check_ids
    assert "passive.cookies.missing_httponly" in check_ids
    assert "passive.transport_tls.mixed_content" in check_ids
    assert "passive.transport_tls.insecure_form_transport" in check_ids
    assert "passive.disclosure.verbose_banner" in check_ids
    assert "passive.disclosure.debug_stacktrace" in check_ids
    assert "passive.cors.wildcard_with_credentials" in check_ids
    assert "passive.http_methods.unnecessary_methods" in check_ids

    # Cookie secret value must NEVER appear in evidence!
    for f in raw:
        assert "SECRET_COOKIE_VALUE_DO_NOT_LEAK" not in str(f.evidence)

    assert len(ctx.observations.get("technologies", [])) >= 2


def test_normalizer_enforces_guardrails_dedupes_sanitizes_and_computes_priority():
    normalizer = FindingNormalizer()
    # Attempt to mark a banner-only finding as CONFIRMED -> guardrail must downgrade it!
    f1 = RawFinding(
        check_id="passive.disclosure.verbose_banner",
        title="Banner leaked",
        category=FindingCategory.TECHNOLOGY,
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        validation_status=ValidationStatus.CONFIRMED,
        endpoint_url="https://app.example.com/",
        description="Banner",
        impact="Info",
        remediation="Hide",
        evidence={"banner_only": True, "authorization": "Bearer abcdef123456"},
    )
    f2 = RawFinding(
        check_id="passive.disclosure.verbose_banner",
        title="Banner leaked",
        category=FindingCategory.TECHNOLOGY,
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        validation_status=ValidationStatus.INFORMATIONAL,
        endpoint_url="https://app.example.com/?ignored=1",
        description="Duplicate",
        impact="Info",
        remediation="Hide",
        evidence={"banner_only": True},
    )

    normalized = normalizer.normalize_and_deduplicate(
        [f1, f2],
        asset_criticality="critical",
        data_sensitivity="restricted",
        externally_exposed=True,
    )
    assert len(normalized) == 1
    item = normalized[0]
    assert item.validation_status == ValidationStatus.INFORMATIONAL
    assert item.confidence != Confidence.CONFIRMED
    assert item.evidence["authorization"] == "[REDACTED]"
    assert item.priority_score > 0
    assert item.priority_factors["asset_criticality"] == "critical"
