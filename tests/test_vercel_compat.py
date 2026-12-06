"""Tests for Vercel WSGI entrypoint and serverless runtime configuration."""

from __future__ import annotations

import tempfile
from pathlib import Path

from app.config import build_runtime_settings


def test_vercel_entrypoint_health_check(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("FLASK_ENV", "testing")
    from api.index import app as vercel_app

    client = vercel_app.test_client()
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"


def test_vercel_runtime_settings_use_writable_tempdir_and_safe_defaults(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    for env_key in (
        "LOCAL_LAB_MODE",
        "REPORT_OUTPUT_DIR",
        "DATABASE_URL",
        "SESSION_COOKIE_SECURE",
        "SCAN_DEFAULT_MAX_PAGES",
        "SCAN_DEFAULT_MAX_DEPTH",
        "SCAN_REQUEST_BUDGET",
        "SCAN_MAX_DURATION_SECONDS",
    ):
        monkeypatch.delenv(env_key, raising=False)

    settings = build_runtime_settings(env_name="development")
    temp_root = Path(tempfile.gettempdir()).resolve().as_posix()
    assert temp_root in settings.database_url
    assert str(Path(tempfile.gettempdir()).resolve()) in settings.report_output_dir
    assert settings.local_lab_mode is False
    assert settings.session_cookie_secure is True
    assert settings.scan_default_max_pages == 10

    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@db.example.com:5432/app")
    pg_settings = build_runtime_settings(env_name="development")
    assert pg_settings.database_url.startswith("postgresql://")
