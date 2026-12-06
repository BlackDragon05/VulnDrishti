"""Phase 6 & 7 tests: SQLi, XSS, CSRF, IDOR, Open Redirect, and external-tool adapters."""

from __future__ import annotations

import httpx
from app.core.enums import Confidence, ScanProfile, ScopeMode, Severity, ValidationStatus
from app.core.scope import ScopePolicy
from app.scanner.checks.active import SafeCSRFCheck, SafeReflectedXSSCheck, SafeSQLiCheck
from app.scanner.checks.additional import (
    IDORCheck,
    NucleiAdapter,
    OpenRedirectCheck,
    OwaspZapAdapter,
    SessionAuthApiCheck,
    SSRFTraversalAndInputHintsCheck,
)
from app.scanner.checks.base import CheckContext
from app.scanner.crawler.models import CrawledPage, CrawlResult, DiscoveredForm, FormInput
from app.scanner.http_client import SafeHttpClient
from tests.conftest import build_lab_mock_transport


def _lab_context(
    pages: list[CrawledPage],
    transport: httpx.MockTransport,
    profile: ScanProfile = ScanProfile.SAFE_ACTIVE,
    auth_identities: list[dict] | None = None,
    config_options: dict | None = None,
) -> CheckContext:
    policy = ScopePolicy.from_base_url(
        "http://127.0.0.1:5050/",
        scope_mode=ScopeMode.LOCAL_LAB,
        local_lab_allowlist=["127.0.0.1"],
        dns_resolver=lambda _h, _p: ["127.0.0.1"],
    )
    client = SafeHttpClient(policy, rate_limit_rps=100.0, transport=transport)
    return CheckContext(
        target_url="http://127.0.0.1:5050/",
        profile=profile,
        http_client=client,
        crawl_result=CrawlResult(pages=pages),
        pages=pages,
        auth_identities=auth_identities or [],
        config_options=config_options or {},
    )


def test_sqli_detects_db_signature_and_guards_against_generic_500():
    page = CrawledPage(
        url="http://127.0.0.1:5050/item?id=1",
        normalized_url="http://127.0.0.1:5050/item?id=1",
        final_url="http://127.0.0.1:5050/item?id=1",
        status_code=200,
        content_type="text/html",
        source="seed",
        depth=0,
        elapsed_ms=5.0,
        headers={},
        body_text="Item 1",
        query_params={"id": ("1",)},
        links=(),
        forms=(),
    )

    ctx = _lab_context([page], build_lab_mock_transport())
    sqli_findings = SafeSQLiCheck().run(ctx)
    ctx.http_client.close()
    assert len(sqli_findings) == 1
    assert sqli_findings[0].check_id == "active.sqli.error_signature"
    assert sqli_findings[0].evidence["db_family"] == "SQLite"
    assert sqli_findings[0].validation_status == ValidationStatus.POTENTIAL

    # Generic 500 without DB signature must NOT trigger SQLi finding.
    generic_500_transport = httpx.MockTransport(
        lambda req: httpx.Response(500, text="Internal Server Error")
        if "'" in str(req.url)
        else httpx.Response(200, text="Stable baseline page")
    )
    ctx2 = _lab_context([page], generic_500_transport)
    assert SafeSQLiCheck().run(ctx2) == []
    ctx2.http_client.close()


def test_xss_distinguishes_unencoded_from_encoded_reflection():
    page = CrawledPage(
        url="http://127.0.0.1:5050/search?q=hello",
        normalized_url="http://127.0.0.1:5050/search?q=hello",
        final_url="http://127.0.0.1:5050/search?q=hello",
        status_code=200,
        content_type="text/html",
        source="seed",
        depth=0,
        elapsed_ms=5.0,
        headers={},
        body_text="Search",
        query_params={"q": ("hello",)},
        links=(),
        forms=(),
    )

    # Unencoded reflection -> potentially executable.
    ctx1 = _lab_context([page], build_lab_mock_transport())
    f_unencoded = SafeReflectedXSSCheck().run(ctx1)
    ctx1.http_client.close()
    assert len(f_unencoded) == 1
    assert f_unencoded[0].check_id == "active.xss.reflected_unencoded"
    assert f_unencoded[0].severity == Severity.HIGH

    # HTML-escaped reflection -> informational (reflection alone is not proof).
    escaped_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            text=f"<p>{str(req.url.params.get('q', '')).replace('<', '&lt;').replace('>', '&gt;')}</p>",
            headers={"Content-Type": "text/html"},
        )
    )
    ctx2 = _lab_context([page], escaped_transport)
    f_encoded = SafeReflectedXSSCheck().run(ctx2)
    ctx2.http_client.close()
    assert len(f_encoded) == 1
    assert f_encoded[0].check_id == "active.xss.reflected_encoded"
    assert f_encoded[0].severity == Severity.INFORMATIONAL
    assert f_encoded[0].evidence["potentially_executable"] is False


def test_csrf_marks_potential_without_submitting_forms():
    requests_sent = []

    def handler(req: httpx.Request) -> httpx.Response:
        requests_sent.append(req.method)
        return httpx.Response(200, text="ok")

    page = CrawledPage(
        url="http://127.0.0.1:5050/profile",
        normalized_url="http://127.0.0.1:5050/profile",
        final_url="http://127.0.0.1:5050/profile",
        status_code=200,
        content_type="text/html",
        source="seed",
        depth=0,
        elapsed_ms=5.0,
        headers={},
        body_text="<form method='post' action='/profile'></form>",
        query_params={},
        links=(),
        forms=(
            DiscoveredForm(
                action="http://127.0.0.1:5050/profile",
                method="POST",
                enctype="application/x-www-form-urlencoded",
                inputs=(FormInput(name="bio", input_type="text"),),
            ),
        ),
    )
    ctx = _lab_context([page], httpx.MockTransport(handler))
    findings = SafeCSRFCheck().run(ctx)
    ctx.http_client.close()

    assert len(findings) == 1
    assert findings[0].validation_status == ValidationStatus.POTENTIAL
    assert requests_sent == []  # Never submits forms!


def test_idor_two_identity_comparison_open_redirect_and_external_adapters():
    def idor_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/orders/10":
            return httpx.Response(200, text='{"order_id": 10, "owner": "student_a", "item": "book"}')
        if req.url.path == "/redirect":
            return httpx.Response(302, headers={"Location": req.url.params.get("next", "/")})
        if req.url.path == "/__vd_redirect_probe":
            return httpx.Response(200, text="probe")
        return httpx.Response(200, text="ok")

    pages = [
        CrawledPage(
            url="http://127.0.0.1:5050/api/orders/10",
            normalized_url="http://127.0.0.1:5050/api/orders/10",
            final_url="http://127.0.0.1:5050/api/orders/10",
            status_code=200,
            content_type="application/json",
            source="seed",
            depth=0,
            elapsed_ms=4.0,
            headers={},
            body_text="{}",
            query_params={},
            links=(),
            forms=(),
        ),
        CrawledPage(
            url="http://127.0.0.1:5050/redirect?next=/",
            normalized_url="http://127.0.0.1:5050/redirect?next=/",
            final_url="http://127.0.0.1:5050/redirect?next=/",
            status_code=200,
            content_type="text/html",
            source="seed",
            depth=0,
            elapsed_ms=4.0,
            headers={},
            body_text="",
            query_params={"next": ("/",)},
            links=(),
            forms=(),
        ),
    ]
    identities = [
        {
            "name": "student_a",
            "headers": {"Authorization": "Bearer lab-a"},
            "owned_urls": ["http://127.0.0.1:5050/api/orders/10"],
        },
        {
            "name": "student_b",
            "headers": {"Authorization": "Bearer lab-b"},
            "owned_urls": [],
        },
    ]
    ctx = _lab_context(
        pages,
        httpx.MockTransport(idor_handler),
        profile=ScanProfile.AUTHENTICATED_LAB,
        auth_identities=identities,
        config_options={"skip_api_spec_probe": True},
    )
    idor_findings = IDORCheck().run(ctx)
    redirect_findings = OpenRedirectCheck().run(ctx)
    api_findings = SessionAuthApiCheck().run(ctx)
    ssrf_findings = SSRFTraversalAndInputHintsCheck().run(ctx)
    ctx.http_client.close()

    assert any(f.check_id == "additional.idor.cross_identity_access" for f in idor_findings)
    assert any(f.check_id == "additional.open_redirect.unvalidated_param" for f in redirect_findings)
    assert any(f.check_id == "additional.api.inventory" for f in api_findings)
    assert isinstance(ssrf_findings, list)

    # Controlled ZAP & Nuclei adapters treat outputs strictly as leads within scope.
    policy = ScopePolicy.from_base_url(
        "http://127.0.0.1:5050/",
        scope_mode=ScopeMode.LOCAL_LAB,
        local_lab_allowlist=["127.0.0.1"],
    )
    zap_leads = OwaspZapAdapter().normalize_alerts(
        [
            {"name": "Header Missing", "risk": "Low", "url": "http://127.0.0.1:5050/"},
            {"name": "Out of Scope", "risk": "High", "url": "https://other.example.com/"},
        ],
        policy,
    )
    assert len(zap_leads) == 1
    assert zap_leads[0].validation_status == ValidationStatus.NEEDS_MANUAL_REVIEW
    assert zap_leads[0].confidence == Confidence.LOW

    nuclei_leads = NucleiAdapter().normalize_jsonl(
        [
            '{"template-id":"http-missing-csp","matched-at":"http://127.0.0.1:5050/","info":{"name":"Missing CSP","severity":"info"}}',
            '{"template-id":"offsite","matched-at":"https://other.example.com/","info":{"name":"Offsite","severity":"high"}}',
        ],
        policy,
    )
    assert len(nuclei_leads) == 1
    assert nuclei_leads[0].validation_status == ValidationStatus.NEEDS_MANUAL_REVIEW
