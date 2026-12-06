"""End-to-end integration tests against the isolated local_lab_app Flask application."""

from __future__ import annotations

import httpx
import pytest
from app.core.enums import ScanProfile, ScopeMode, ValidationStatus
from app.core.scope import ScopePolicy
from app.scanner.orchestrator import ScanOrchestrator
from scripts.local_lab_app import lab_app


@pytest.mark.integration
def test_orchestrator_end_to_end_against_local_lab_wsgi_app():
    base_url = "http://127.0.0.1:5050/"
    policy = ScopePolicy.from_base_url(
        base_url,
        scope_mode=ScopeMode.LOCAL_LAB,
        local_lab_allowlist=["127.0.0.1"],
        dns_resolver=lambda _h, _p: ["127.0.0.1"],
    )
    orchestrator = ScanOrchestrator(
        scope_policy=policy,
        profile=ScanProfile.SAFE_ACTIVE,
        max_pages=20,
        max_depth=2,
        rate_limit_rps=100.0,
        request_budget=150,
        transport=httpx.WSGITransport(app=lab_app),
        config_options={"skip_tls_socket_check": True, "skip_approved_backup_probe": True},
    )
    result = orchestrator.run(base_url)

    assert result.stopped_reason == "completed"
    assert len(result.crawl_result.pages) >= 5
    check_ids = {f.check_id for f in result.findings}
    assert "passive.security_headers.missing_csp" in check_ids
    assert "passive.cookies.missing_httponly" in check_ids
    assert "passive.tech_fingerprint.werkzeug" in check_ids
    assert "active.xss.reflected_unencoded" in check_ids
    assert "active.sqli.error_signature" in check_ids
    assert "active.csrf.missing_form_token" in check_ids
    assert "additional.idor.guided_review" in check_ids
    assert "additional.open_redirect.unvalidated_param" in check_ids
    assert "additional.api.inventory" in check_ids
    assert all(f.validation_status != ValidationStatus.CONFIRMED for f in result.findings)
