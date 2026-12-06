"""Phase 10 & 11 tests: reports, scan comparison, auth/CSRF, path traversal, and target SSRF guards."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.core.enums import ScanProfile
from app.extensions import db
from app.models import Scan, Target
from app.services.demo_service import seed_synthetic_demo_data
from app.services.report_service import POINT_IN_TIME_STATEMENT, compare_scans
from app.services.scan_service import enforce_data_retention


def test_unauthenticated_access_blocked_on_dashboard_and_api(client):
    assert client.get("/").status_code == 302
    assert client.get("/targets").status_code == 302
    api_resp = client.get("/api/v1/scans")
    assert api_resp.status_code == 401
    assert api_resp.get_json()["error"]["code"] == "authentication_required"


def test_csrf_protection_blocks_forged_posts(auth_client):
    # POST without csrf_token must be rejected with 400 by CSRFProtect.
    resp = auth_client.post(
        "/targets",
        data={"action": "create_target", "name": "No CSRF", "base_url": "http://127.0.0.1:5050/"},
    )
    assert resp.status_code == 400


def test_server_side_authorization_gate_blocks_unconfirmed_scan(app, auth_client, csrf_token):
    with app.app_context():
        t = Target(name="Lab", base_url="http://127.0.0.1:5050/", scope_mode="local_lab")
        db.session.add(t)
        db.session.commit()
        target_id = t.id

    # Missing authorization checklist -> 403 error from API!
    resp = auth_client.post(
        "/api/v1/scans",
        headers={"X-CSRFToken": csrf_token},
        json={
            "target_id": target_id,
            "profile": ScanProfile.PASSIVE.value,
            "authorized_confirmed": False,
            "acknowledgement_checklist": {},
        },
    )
    assert resp.status_code == 403
    assert resp.get_json()["error"]["code"] == "authorization_required"


def test_api_target_registration_blocks_ssrf_metadata_and_odd_ips(auth_client, csrf_token):
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.10/",
        "http://0177.0.0.1/",
        "https://user:pass@example.com/",
    ):
        resp = auth_client.post(
            "/api/v1/targets",
            headers={"X-CSRFToken": csrf_token},
            json={"name": "Bad SSRF", "base_url": bad_url, "scope_mode": "authorized_remote"},
        )
        assert resp.status_code == 400


def test_reports_comparison_path_traversal_and_retention(app, auth_client, csrf_token):
    with app.app_context():
        seed_synthetic_demo_data()
        scans = Scan.query.order_by(Scan.id.asc()).all()
        assert len(scans) == 2
        scan1_id, scan2_id = scans[0].id, scans[1].id

        comp = compare_scans(scans[0], scans[1])
        assert comp["counts"]["recurring"] == 1
        assert comp["counts"]["resolved"] == 1
        assert comp["counts"]["new"] == 1

    # HTML, JSON, and PDF report exports work and contain mandatory disclaimer.
    json_resp = auth_client.get(f"/api/v1/scans/{scan2_id}/export.json")
    assert json_resp.status_code == 200
    payload = json_resp.get_json()
    assert POINT_IN_TIME_STATEMENT in payload["disclaimer"]

    html_resp = auth_client.get(f"/api/v1/scans/{scan2_id}/export.html")
    assert html_resp.status_code == 200
    html_text = html_resp.get_data(as_text=True)
    assert POINT_IN_TIME_STATEMENT in html_text
    assert "Point-in-time assessment" in html_text

    pdf_resp = auth_client.get(f"/api/v1/scans/{scan2_id}/export.pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b"%PDF")

    # Compare endpoint & page
    cmp_api = auth_client.get(f"/api/v1/scans/compare?baseline={scan1_id}&current={scan2_id}")
    assert cmp_api.status_code == 200
    assert cmp_api.get_json()["counts"] == {"new": 1, "resolved": 1, "recurring": 1}

    # Path traversal defense on report download endpoint
    trav = auth_client.get("/api/v1/reports/download/..%2F..%2Fapp%2F__init__.py")
    assert trav.status_code == 400
    assert trav.get_json()["error"]["code"] == "invalid_path"

    # Data retention purge test
    with app.app_context():
        old_scan = db.session.get(Scan, scan1_id)
        old_scan.created_at = datetime.now(UTC) - timedelta(days=120)
        db.session.commit()
        deleted = enforce_data_retention(90)
        assert deleted == 1
