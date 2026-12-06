"""Additional integration tests for ThreatIntelligenceService, ScanService, and dashboard/API routes."""

from __future__ import annotations

import httpx
from app.core.enums import ScanProfile, ScopeMode
from app.core.scope import ScopePolicy
from app.extensions import db
from app.integrations.cache import TTLCache
from app.integrations.crtsh import CrtShProvider
from app.integrations.manager import IntegrationManager
from app.integrations.nvd import NvdProvider
from app.integrations.virustotal import VirusTotalProvider
from app.models import IntelligenceRecord, Scan, Target
from app.services.scan_service import create_authorized_scan, execute_scan_sync
from app.services.threat_intelligence_service import ThreatIntelligenceService
from tests.conftest import build_lab_mock_transport


def test_scope_policy_subdomain_allowlist_and_path_allowlist():
    policy = ScopePolicy.from_base_url(
        "https://example.org/",
        scope_mode=ScopeMode.AUTHORIZED_REMOTE,
        allow_subdomains=True,
        path_allowlist=["/app", "/api"],
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
    )
    assert policy.is_url_in_scope("https://api.example.org/app/v1", resolve_dns=True) is True
    assert policy.is_url_in_scope("https://api.example.org/other", resolve_dns=True) is False
    assert policy.is_url_in_scope("https://example.org/app/logout", resolve_dns=True) is False


def test_threat_intelligence_service_enriches_nvd_crtsh_and_virustotal(app):
    with app.app_context():
        settings = app.config["VULNDRISHTI_SETTINGS"]
        cache = TTLCache(3600)
        manager = IntegrationManager(settings)
        manager.nvd = NvdProvider(
            enabled=True,
            cache=cache,
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(
                    200,
                    json={
                        "totalResults": 1,
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": "CVE-2023-1234",
                                    "descriptions": [{"lang": "en", "value": "Test CVE"}],
                                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.3}}]},
                                    "weaknesses": [],
                                    "references": [],
                                }
                            }
                        ],
                    },
                )
            ),
        )
        manager.crtsh = CrtShProvider(
            enabled=True,
            rate_limit_rps=100.0,
            cache=cache,
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(
                    200,
                    json=[
                        {
                            "common_name": "app.example.org",
                            "name_value": "app.example.org\nstage.example.org",
                            "issuer_name": "Test CA",
                            "not_before": "2026-01-01T00:00:00",
                            "not_after": "2027-01-01T00:00:00",
                        }
                    ],
                )
            ),
        )
        manager.virustotal = VirusTotalProvider(
            enabled=True,
            api_key="vt-mock-key-123456",
            cache=cache,
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "reputation": 0,
                                "last_analysis_stats": {
                                    "malicious": 0,
                                    "suspicious": 0,
                                    "harmless": 50,
                                    "undetected": 10,
                                },
                            }
                        }
                    },
                )
            ),
        )
        manager._providers = {
            "nvd": manager.nvd,
            "crtsh": manager.crtsh,
            "virustotal": manager.virustotal,
        }

        ti_service = ThreatIntelligenceService(manager, cache_ttl_seconds=3600)
        t = Target(name="Public Example", base_url="https://example.org/", scope_mode="authorized_remote")
        db.session.add(t)
        db.session.flush()
        s = Scan(target_id=t.id, profile=ScanProfile.PASSIVE.value, authorized_confirmed=True, authorized_by="admin")
        db.session.add(s)
        db.session.commit()

        findings, notes = ti_service.enrich_scan_results(
            scan_id=s.id,
            target_id=t.id,
            target_url="https://example.org/",
            technologies=[{"name": "nginx", "version": "1.24.0", "evidence_source": "header:server"}],
        )
        assert notes == []
        check_ids = {f.check_id for f in findings}
        assert "intel.nvd.nginx" in check_ids
        assert "intel.crtsh.ct_candidates" in check_ids
        assert "intel.virustotal.reputation" in check_ids
        assert IntelligenceRecord.query.filter_by(scan_id=s.id).count() == 3


def test_dashboard_and_api_end_to_end_flows(app, auth_client, csrf_token):
    # Register target via API
    t_resp = auth_client.post(
        "/api/v1/targets",
        headers={"X-CSRFToken": csrf_token},
        json={
            "name": "API Lab Target",
            "base_url": "http://127.0.0.1:5050/",
            "scope_mode": "local_lab",
            "asset_criticality": "high",
        },
    )
    assert t_resp.status_code == 201
    target_id = t_resp.get_json()["id"]

    # Create scan via API without starting async thread, then execute synchronously with mock transport
    s_resp = auth_client.post(
        "/api/v1/scans",
        headers={"X-CSRFToken": csrf_token},
        json={
            "target_id": target_id,
            "profile": "safe_active",
            "authorized_confirmed": True,
            "acknowledgement_checklist": {
                "ownership_or_permission": True,
                "acceptable_use": True,
                "exact_scope_reviewed": True,
                "profile_impact_reviewed": True,
            },
            "start_async": False,
        },
    )
    assert s_resp.status_code == 201
    scan_id = s_resp.get_json()["id"]

    with app.app_context():
        settings = app.config["VULNDRISHTI_SETTINGS"]
        execute_scan_sync(
            scan_id,
            settings=settings,
            transport=build_lab_mock_transport(),
            threat_intel_service=None,
            config_options={"skip_tls_socket_check": True, "skip_approved_backup_probe": True},
        )

    # Check Scan Details, Findings, Finding Details, AI Analysis API, and Manual Review API
    assert auth_client.get(f"/scans/{scan_id}").status_code == 200
    assert auth_client.get(f"/api/v1/scans/{scan_id}").status_code == 200
    assert auth_client.get("/findings").status_code == 200

    with app.app_context():
        scan = db.session.get(Scan, scan_id)
        finding_id = scan.findings[0].id

    assert auth_client.get(f"/findings/{finding_id}").status_code == 200

    ai_resp = auth_client.post(
        f"/api/v1/findings/{finding_id}/analysis",
        headers={"X-CSRFToken": csrf_token},
    )
    assert ai_resp.status_code == 200
    assert ai_resp.get_json()["provider"] == "offline_fallback"

    rev_resp = auth_client.post(
        f"/api/v1/findings/{finding_id}/review",
        headers={"X-CSRFToken": csrf_token},
        json={"validation_status": "needs_manual_review", "manual_review_notes": "Checked in lab"},
    )
    assert rev_resp.status_code == 200
    assert rev_resp.get_json()["validation_status"] == "needs_manual_review"

    # Integration connection test (Gemini disabled -> offline fallback ready)
    test_ai = auth_client.post(
        "/api/v1/integrations/gemini/test",
        headers={"X-CSRFToken": csrf_token},
    )
    assert test_ai.status_code == 200
    assert test_ai.get_json()["ok"] is True

    # Verify create_authorized_scan helper rejects missing checklist items
    with app.app_context():
        target = db.session.get(Target, target_id)
        try:
            create_authorized_scan(
                target=target,
                profile="passive",
                authorized_confirmed=True,
                acknowledgement_checklist={"ownership_or_permission": True},
                authorized_by="admin",
                settings=app.config["VULNDRISHTI_SETTINGS"],
            )
            raise AssertionError("Expected AuthorizationError")
        except Exception as exc:
            assert "Incomplete authorization checklist" in str(exc)


def test_simplified_ui_logo_terms_no_banner_and_hidden_api_keys(app, auth_client, csrf_token):
    # 1. Login page does not highlight 'admin', shows logo, and omits dev credential hint.
    anon_client = app.test_client()
    login_html = anon_client.get("/login").get_data(as_text=True)
    assert 'placeholder="Username"' in login_html
    assert "ADMIN_USERNAME" not in login_html
    assert "vulndrishti-logo.png" in login_html

    # 2. Dashboard pages omit Authorized Use Only banner and show VulnDrishti logo.
    overview_html = auth_client.get("/").get_data(as_text=True)
    assert "Authorized Use Only:" not in overview_html
    assert "vulndrishti-logo.png" in overview_html

    # 3. Targets page uses simplified form (no scope_mode, asset_criticality, data_sensitivity, Scope Notes,
    #    Mandatory Authorization Checklist, or Authorization Reference / Notes) + Terms & Conditions.
    targets_html = auth_client.get("/targets").get_data(as_text=True)
    assert 'name="scope_mode"' not in targets_html
    assert 'name="asset_criticality"' not in targets_html
    assert 'name="data_sensitivity"' not in targets_html
    assert "Scope Notes" not in targets_html
    assert "Mandatory Authorization Checklist" not in targets_html
    assert "Authorization Reference / Notes" not in targets_html

    # Register target via simplified UI form -> auto-infers local_lab for 127.0.0.1 and auto-classifies post-scan.
    reg_resp = auth_client.post(
        "/targets",
        data={
            "csrf_token": csrf_token,
            "action": "create_target",
            "name": "Simple Lab",
            "base_url": "http://127.0.0.1:5050/",
        },
        follow_redirects=True,
    )
    assert reg_resp.status_code == 200
    reg_html = reg_resp.get_data(as_text=True)
    assert "Terms &amp; Conditions" in reg_html
    assert 'name="accept_terms"' in reg_html
    with app.app_context():
        target = Target.query.filter_by(name="Simple Lab").first()
        assert target is not None
        assert target.scope_mode == "local_lab"
        target_id = target.id
        scan = create_authorized_scan(
            target=target,
            profile="safe_active",
            authorized_confirmed=True,
            acknowledgement_checklist={
                "ownership_or_permission": True,
                "acceptable_use": True,
                "exact_scope_reviewed": True,
                "profile_impact_reviewed": True,
            },
            authorized_by="admin",
            settings=app.config["VULNDRISHTI_SETTINGS"],
        )
        execute_scan_sync(
            scan.id,
            settings=app.config["VULNDRISHTI_SETTINGS"],
            transport=build_lab_mock_transport(),
            threat_intel_service=None,
            config_options={"skip_tls_socket_check": True, "skip_approved_backup_probe": True},
        )
        scan_id = scan.id

    # After-scan details and HTML report show Asset Criticality and Data Sensitivity.
    detail_html = auth_client.get(f"/scans/{scan_id}").get_data(as_text=True)
    assert "Asset Criticality:" in detail_html
    assert "Data Sensitivity:" in detail_html

    report_html = auth_client.get(f"/api/v1/scans/{scan_id}/export.html").get_data(as_text=True)
    assert "Asset Criticality" in report_html
    assert "Data Sensitivity" in report_html
    assert "data:image/png;base64," in report_html

    # Verify UI Terms & Conditions gate rejects start_scan when accept_terms is unchecked.
    no_terms_resp = auth_client.post(
        "/targets",
        data={
            "csrf_token": csrf_token,
            "action": "start_scan",
            "target_id": target_id,
            "profile": "passive",
        },
        follow_redirects=True,
    )
    assert "Explicit authorization confirmation is required" in no_terms_resp.get_data(as_text=True)

    # 4. Settings page never displays API key info to admin (or normal users).
    settings_html = auth_client.get("/settings").get_data(as_text=True)
    assert "API Keys" not in settings_html
    assert "Key Configured" not in settings_html
    assert "NVD_API_KEY" not in settings_html
    assert "VIRUSTOTAL_API_KEY" not in settings_html
    assert "GEMINI_API_KEY" not in settings_html


def test_remove_scan_history_and_target_controls(app, auth_client, csrf_token):
    from app.models import User
    from tests.conftest import extract_csrf_token

    # Create a normal analyst user and verify they can remove scans and targets.
    with app.app_context():
        analyst = User(username="normal_analyst", role="analyst", is_active=True)
        analyst.set_password("analyst-pass-123")
        viewer = User(username="readonly_viewer", role="viewer", is_active=True)
        viewer.set_password("viewer-pass-123")
        db.session.add_all([analyst, viewer])
        db.session.commit()

    analyst_client = app.test_client()
    login_page = analyst_client.get("/login").get_data(as_text=True)
    login_tok = extract_csrf_token(login_page)
    analyst_client.post(
        "/login",
        data={"csrf_token": login_tok, "username": "normal_analyst", "password": "analyst-pass-123"},
    )
    a_tok = extract_csrf_token(analyst_client.get("/targets").get_data(as_text=True))

    # Create 2 targets and 2 scans via API as analyst.
    t1 = analyst_client.post(
        "/api/v1/targets",
        headers={"X-CSRFToken": a_tok},
        json={"name": "Target One", "base_url": "http://127.0.0.1:5050/"},
    ).get_json()["id"]
    t2 = analyst_client.post(
        "/api/v1/targets",
        headers={"X-CSRFToken": a_tok},
        json={"name": "Target Two", "base_url": "http://localhost:5050/"},
    ).get_json()["id"]

    checklist = {
        "ownership_or_permission": True,
        "acceptable_use": True,
        "exact_scope_reviewed": True,
        "profile_impact_reviewed": True,
    }
    s1 = analyst_client.post(
        "/api/v1/scans",
        headers={"X-CSRFToken": a_tok},
        json={"target_id": t1, "authorized_confirmed": True, "acknowledgement_checklist": checklist, "start_async": False},
    ).get_json()["id"]
    s2 = analyst_client.post(
        "/api/v1/scans",
        headers={"X-CSRFToken": a_tok},
        json={"target_id": t2, "authorized_confirmed": True, "acknowledgement_checklist": checklist, "start_async": False},
    ).get_json()["id"]

    # Scan history page shows Clear History and Remove buttons.
    scans_html = analyst_client.get("/scans").get_data(as_text=True)
    assert "Clear History" in scans_html
    assert f"/scans/{s1}/delete" in scans_html

    # 1. Remove single scan via UI form.
    del_s1 = analyst_client.post(
        f"/scans/{s1}/delete",
        data={"csrf_token": a_tok},
        follow_redirects=True,
    )
    assert del_s1.status_code == 200
    with app.app_context():
        assert db.session.get(Scan, s1) is None
        assert db.session.get(Scan, s2) is not None

    # 2. Clear remaining scan history via UI form.
    clear_resp = analyst_client.post(
        "/scans/clear",
        data={"csrf_token": a_tok},
        follow_redirects=True,
    )
    assert clear_resp.status_code == 200
    with app.app_context():
        assert Scan.query.count() == 0

    # 3. Remove target via UI form and via DELETE API.
    del_t1 = analyst_client.post(
        f"/targets/{t1}/delete",
        data={"csrf_token": a_tok},
        follow_redirects=True,
    )
    assert del_t1.status_code == 200
    del_t2 = analyst_client.delete(f"/api/v1/targets/{t2}", headers={"X-CSRFToken": a_tok})
    assert del_t2.status_code == 200
    assert del_t2.get_json()["deleted"] is True
    with app.app_context():
        assert Target.query.count() == 0

    # 4. Viewer role cannot clear scans or delete targets.
    viewer_client = app.test_client()
    v_login_tok = extract_csrf_token(viewer_client.get("/login").get_data(as_text=True))
    viewer_client.post(
        "/login",
        data={"csrf_token": v_login_tok, "username": "readonly_viewer", "password": "viewer-pass-123"},
    )
    v_tok = extract_csrf_token(viewer_client.get("/targets").get_data(as_text=True))
    assert viewer_client.post("/scans/clear", data={"csrf_token": v_tok}).status_code == 403
    assert viewer_client.delete("/api/v1/scans", headers={"X-CSRFToken": v_tok}).status_code == 403
    assert viewer_client.delete("/api/v1/targets/1", headers={"X-CSRFToken": v_tok}).status_code == 403
