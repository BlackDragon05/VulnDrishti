"""Phase 1 & 2 tests: app factory, config validation, logging redaction, and database models."""

from __future__ import annotations

import logging

import pytest
from app import create_app
from app.core.enums import Confidence, ScanProfile, Severity, ValidationStatus
from app.core.exceptions import ConfigError
from app.core.logging import SecretRedactionFilter
from app.core.security import clear_runtime_secrets, register_runtime_secret
from app.extensions import db
from app.models import Endpoint, Finding, IntegrationConfig, Scan, ScanEvent, Target
from sqlalchemy.exc import IntegrityError


def test_health_route_returns_ok(client):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "ok"
    assert data["service"] == "vulndrishti"


def test_config_validation_rejects_unsafe_production_secrets():
    with pytest.raises(ConfigError):
        create_app(
            env_name="production",
            config_overrides={
                "secret_key": "dev-secret-change-me",
                "database_url": "sqlite:///:memory:",
            },
        )

    with pytest.raises(ConfigError):
        create_app(
            env_name="testing",
            config_overrides={
                "scan_request_timeout_seconds": -5.0,
                "database_url": "sqlite:///:memory:",
            },
        )


def test_secret_redaction_filter_scrubs_api_keys_and_headers():
    clear_runtime_secrets()
    register_runtime_secret("super_secret_vt_key_987654")
    filt = SecretRedactionFilter()
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Calling API with x-apikey: super_secret_vt_key_987654 and Authorization: Bearer tok_abc123456 and AQ.MockFakeKeyPattern0123456789",
        args=(),
        exc_info=None,
    )
    filt.filter(record)
    assert "super_secret_vt_key_987654" not in record.msg
    assert "tok_abc123456" not in record.msg
    assert "AQ.MockFakeKeyPattern0123456789" not in record.msg
    assert "[REDACTED]" in record.msg
    clear_runtime_secrets()


def test_models_relations_cascade_delete_and_auth_constraint(app):
    with app.app_context():
        target = Target(name="Demo Target", base_url="http://127.0.0.1:5050/", scope_mode="local_lab")
        db.session.add(target)
        db.session.flush()

        # Check DB-level constraint requiring authorized_confirmed = True.
        bad_scan = Scan(
            target_id=target.id,
            profile=ScanProfile.PASSIVE.value,
            authorized_confirmed=False,
        )
        db.session.add(bad_scan)
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()

        target = Target(name="Demo Target", base_url="http://127.0.0.1:5050/", scope_mode="local_lab")
        db.session.add(target)
        db.session.flush()

        scan = Scan(
            target_id=target.id,
            profile=ScanProfile.PASSIVE.value,
            authorized_confirmed=True,
            authorized_by="admin",
        )
        db.session.add(scan)
        db.session.flush()

        ep = Endpoint(scan_id=scan.id, url="http://127.0.0.1:5050/", normalized_url="http://127.0.0.1:5050/")
        finding = Finding(
            scan_id=scan.id,
            target_id=target.id,
            fingerprint="a" * 64,
            check_id="passive.headers",
            title="Test finding",
            category="security_headers",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.HIGH.value,
            validation_status=ValidationStatus.POTENTIAL.value,
            endpoint_url="http://127.0.0.1:5050/",
        )
        ev = ScanEvent(scan_id=scan.id, level="info", event_type="test", message="Started")
        db.session.add_all([ep, finding, ev])
        db.session.commit()

        # Deleting target cascades cleanly to scan, endpoints, findings, and events.
        db.session.delete(target)
        db.session.commit()

        assert Scan.query.count() == 0
        assert Endpoint.query.count() == 0
        assert Finding.query.count() == 0
        assert ScanEvent.query.count() == 0


def test_integration_configs_seeded_without_secrets(app):
    with app.app_context():
        configs = {c.provider_name: c for c in IntegrationConfig.query.all()}
        assert "nvd" in configs
        assert "crtsh" in configs
        assert "virustotal" in configs
        assert "gemini" in configs
        assert configs["crtsh"].auth_mode == "none"
        assert configs["crtsh"].key_configured is False


def test_dashboard_empty_states_load_after_login(auth_client):
    for route in ("/", "/targets", "/scans", "/scans/compare", "/findings", "/settings"):
        resp = auth_client.get(route)
        assert resp.status_code == 200


def test_create_user_cli_and_analyst_rbac(app, client):
    from tests.conftest import extract_csrf_token

    runner = app.test_cli_runner()
    res = runner.invoke(
        args=[
            "create-user",
            "--username",
            "test_analyst",
            "--password",
            "sample-pass-999",
            "--role",
            "analyst",
        ]
    )
    assert res.exit_code == 0
    assert "Created user 'test_analyst' with role 'analyst'" in res.output

    login_page = client.get("/login")
    token = extract_csrf_token(login_page.get_data(as_text=True))
    login_resp = client.post(
        "/login",
        data={"csrf_token": token, "username": "test_analyst", "password": "sample-pass-999"},
        follow_redirects=False,
    )
    assert login_resp.status_code == 302
    assert client.get("/").status_code == 200

    # Analyst cannot access administrator-only maintenance or demo seed routes.
    targets_page = client.get("/targets")
    csrf_tok = extract_csrf_token(targets_page.get_data(as_text=True))
    assert (
        client.post("/api/v1/maintenance/retention", headers={"X-CSRFToken": csrf_tok}).status_code
        == 403
    )
    assert client.post("/demo/seed", data={"csrf_token": csrf_tok}).status_code == 403


def test_self_registration_requires_valid_email_and_assigns_analyst_role(app, client):
    from app.models import User
    from tests.conftest import extract_csrf_token

    login_html = client.get("/login").get_data(as_text=True)
    assert "Create Account" in login_html
    assert "/register" in login_html

    reg_page = client.get("/register")
    assert reg_page.status_code == 200
    reg_tok = extract_csrf_token(reg_page.get_data(as_text=True))

    # Missing email is rejected with 400.
    bad_no_email = client.post(
        "/register",
        data={
            "csrf_token": reg_tok,
            "username": "new_user_1",
            "email": "",
            "password": "Pass@1234",
            "confirm_password": "Pass@1234",
        },
    )
    assert bad_no_email.status_code == 400
    assert "valid email address is required" in bad_no_email.get_data(as_text=True)

    # Valid registration succeeds, sets role='analyst' (ignoring forged role param), and logs in.
    ok_reg = client.post(
        "/register",
        data={
            "csrf_token": reg_tok,
            "username": "new_user_1",
            "email": "User1@Example.com",
            "password": "Pass@1234",
            "confirm_password": "Pass@1234",
            "role": "administrator",
        },
        follow_redirects=False,
    )
    assert ok_reg.status_code == 302
    with app.app_context():
        u = User.query.filter_by(username="new_user_1").first()
        assert u is not None
        assert u.email == "user1@example.com"
        assert u.role == "analyst"

    # Logout and verify user can sign in using their registered email as well.
    dash_tok = extract_csrf_token(client.get("/targets").get_data(as_text=True))
    client.post("/logout", data={"csrf_token": dash_tok})
    login_tok = extract_csrf_token(client.get("/login").get_data(as_text=True))
    email_login = client.post(
        "/login",
        data={"csrf_token": login_tok, "username": "user1@example.com", "password": "Pass@1234"},
        follow_redirects=False,
    )
    assert email_login.status_code == 302
    assert client.get("/").status_code == 200
