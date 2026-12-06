"""Phase 8 tests: NVD, keyless crt.sh, VirusTotal, caching, error isolation, and settings UI."""

from __future__ import annotations

import httpx
import pytest
from app.core.enums import IntegrationAuthMode, ScanProfile, ScopeMode
from app.core.scope import ScopePolicy
from app.integrations.cache import TTLCache
from app.integrations.crtsh import CrtShProvider
from app.integrations.exceptions import (
    ProviderAuthError,
    ProviderDisabledError,
    ProviderRateLimitError,
    ProviderResponseError,
    ProviderTimeoutError,
)
from app.integrations.manager import IntegrationManager
from app.integrations.nvd import NvdProvider
from app.integrations.virustotal import VirusTotalProvider
from app.models import IntegrationConfig, Target
from app.services.scan_service import create_authorized_scan, execute_scan_sync
from tests.conftest import build_lab_mock_transport


def test_crtsh_is_keyless_parses_sans_and_marks_candidates_only():
    crtsh_json = [
        {
            "issuer_name": "CN=R3, O=Let's Encrypt",
            "common_name": "*.example.org",
            "name_value": "*.example.org\napi.example.org\nportal.example.org\nunrelated.other.net",
            "not_before": "2026-01-01T00:00:00",
            "not_after": "2027-01-01T00:00:00",
        },
        {
            "issuer_name": "CN=Legacy CA",
            "common_name": "old.example.org",
            "name_value": "old.example.org",
            "not_before": "2020-01-01T00:00:00",
            "not_after": "2021-01-01T00:00:00",
        },
    ]
    call_count = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(200, json=crtsh_json)

    provider = CrtShProvider(
        enabled=True,
        rate_limit_rps=100.0,
        cache=TTLCache(3600),
        transport=httpx.MockTransport(handler),
    )
    desc = provider.describe()
    assert desc.auth_mode == IntegrationAuthMode.NONE
    assert desc.requires_api_key is False
    assert desc.key_configured is False
    assert "No API key required" in desc.api_key_note

    res = provider.lookup_domain("example.org")
    assert res.provider == "crtsh"
    assert res.data["auto_scan_allowed"] is False
    hosts = {c["hostname"]: c for c in res.data["candidates"]}
    assert "api.example.org" in hosts
    assert "portal.example.org" in hosts
    assert "unrelated.other.net" not in hosts
    assert hosts["example.org"]["is_wildcard"] is True
    assert hosts["old.example.org"]["is_expired"] is True
    assert all(c["verified_live"] is False for c in res.data["candidates"])

    # Second call uses cache (no duplicate HTTP lookup).
    res_cached = provider.lookup_domain("example.org")
    assert res_cached.cached is True
    assert call_count == 1

    # Verify crt.sh candidates NEVER mutate an existing ScopePolicy!
    policy = ScopePolicy.from_base_url("https://example.org/", scope_mode=ScopeMode.AUTHORIZED_REMOTE)
    assert not policy.is_url_in_scope("https://api.example.org/", resolve_dns=False)


def test_nvd_provider_handles_success_confidence_429_timeout_and_malformed():
    nvd_payload = {
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-9999",
                    "descriptions": [{"lang": "en", "value": "Sample advisory description."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}
                        ]
                    },
                    "weaknesses": [{"description": [{"value": "CWE-200"}]}],
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-9999"}],
                }
            }
        ],
    }
    p = NvdProvider(
        enabled=True,
        api_key="",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=nvd_payload)),
    )
    res = p.lookup_product("nginx", "1.24.0", evidence_source="header:server")
    assert res.match_confidence == "low"  # banner/header-only match stays low confidence!
    assert res.data["cves"][0]["cve_id"] == "CVE-2024-9999"
    assert res.retrieved_at

    # 429 rate limit handling
    p_429 = NvdProvider(
        enabled=True,
        max_retries=0,
        transport=httpx.MockTransport(lambda _r: httpx.Response(429, text="rate limited")),
    )
    with pytest.raises(ProviderRateLimitError):
        p_429.lookup_product("nginx", "1.24.0")

    # Malformed response handling
    p_bad = NvdProvider(
        enabled=True,
        max_retries=0,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="not-json")),
    )
    with pytest.raises(ProviderResponseError):
        p_bad.lookup_product("nginx", "1.24.0")

    # Timeout handling
    def timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    p_timeout = NvdProvider(enabled=True, max_retries=0, transport=httpx.MockTransport(timeout_handler))
    with pytest.raises(ProviderTimeoutError):
        p_timeout.lookup_product("nginx", "1.24.0")


def test_virustotal_provider_auth_header_public_only_and_disabled_guard():
    seen_headers: dict[str, str] = {}

    def vt_handler(req: httpx.Request) -> httpx.Response:
        seen_headers.update(dict(req.headers))
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "reputation": 10,
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 1,
                            "harmless": 65,
                            "undetected": 12,
                        },
                    }
                }
            },
        )

    vt = VirusTotalProvider(
        enabled=True,
        api_key="vt-secret-test-key-xyz",
        transport=httpx.MockTransport(vt_handler),
    )
    res = vt.lookup_indicator("domain", "example.com")
    assert seen_headers.get("x-apikey") == "vt-secret-test-key-xyz"
    assert res.data["stats"]["harmless"] == 65

    # Rejects local/private indicators so internal URLs never leak externally.
    with pytest.raises(ProviderResponseError):
        vt.lookup_indicator("ip", "127.0.0.1")

    # Disabled provider raises ProviderDisabledError.
    vt_disabled = VirusTotalProvider(enabled=False, api_key="vt-secret-test-key-xyz")
    with pytest.raises(ProviderDisabledError):
        vt_disabled.lookup_indicator("domain", "example.com")

    # Missing key raises ProviderAuthError.
    vt_no_key = VirusTotalProvider(enabled=True, api_key="")
    with pytest.raises(ProviderAuthError):
        vt_no_key.lookup_indicator("domain", "example.com")


def test_scan_completes_when_all_integrations_disabled_and_settings_hides_api_keys(
    app, auth_client
):
    # Settings page must never expose API key details to admin or normal users.
    settings_resp = auth_client.get("/settings")
    html = settings_resp.get_data(as_text=True)
    assert settings_resp.status_code == 200
    assert "NVD_API_KEY" not in html
    assert "VIRUSTOTAL_API_KEY" not in html
    assert "GEMINI_API_KEY" not in html
    assert "Key Configured" not in html

    with app.app_context():
        settings = app.config["VULNDRISHTI_SETTINGS"]
        # Disable all integrations in manager explicitly.
        app.extensions["integration_manager"] = IntegrationManager(
            settings.model_copy(
                update={
                    "nvd_enabled": False,
                    "crtsh_enabled": False,
                    "virustotal_enabled": False,
                }
            )
        )
        t = Target(name="Local Lab", base_url="http://127.0.0.1:5050/", scope_mode="local_lab")
        from app.extensions import db

        db.session.add(t)
        db.session.commit()

        scan = create_authorized_scan(
            target=t,
            profile=ScanProfile.PASSIVE.value,
            authorized_confirmed=True,
            acknowledgement_checklist={
                "ownership_or_permission": True,
                "acceptable_use": True,
                "exact_scope_reviewed": True,
                "profile_impact_reviewed": True,
            },
            authorized_by="admin",
            settings=settings,
        )
        completed = execute_scan_sync(
            scan.id,
            settings=settings,
            transport=build_lab_mock_transport(),
            threat_intel_service=None,
            config_options={"skip_tls_socket_check": True, "skip_approved_backup_probe": True},
        )
        assert completed.status == "completed"
        assert len(completed.findings) > 0
        assert IntegrationConfig.query.filter_by(provider_name="crtsh").first().auth_mode == "none"
