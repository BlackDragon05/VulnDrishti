"""Application configuration with Pydantic startup validation."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from app.core.enums import ScanProfile
from app.core.exceptions import ConfigError
from app.core.security import register_runtime_secret

BASE_DIR = Path(__file__).resolve().parent.parent


class RuntimeSettings(BaseModel):
    """Validated runtime settings ensuring safe defaults and sane bounds."""

    flask_env: Literal["development", "testing", "production"] = "development"
    secret_key: str = Field(min_length=8)
    database_url: str = Field(min_length=1)
    report_output_dir: str = "instance/reports"

    admin_username: str = Field(default="admin", min_length=2, max_length=64)
    admin_password: str = ""
    admin_password_hash: str = ""

    session_cookie_secure: bool = False
    session_cookie_httponly: bool = True
    session_cookie_samesite: Literal["Lax", "Strict", "None"] = "Lax"
    data_retention_days: int = Field(default=90, ge=1, le=3650)

    local_lab_mode: bool = True
    local_lab_allowlist: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost"])

    scan_default_profile: ScanProfile = ScanProfile.PASSIVE
    scan_request_timeout_seconds: float = Field(default=10.0, gt=0.1, le=60.0)
    scan_max_redirects: int = Field(default=5, ge=0, le=10)
    scan_max_response_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=20 * 1024 * 1024)
    scan_rate_limit_rps: float = Field(default=2.0, gt=0.0, le=25.0)
    scan_max_concurrency: int = Field(default=2, ge=1, le=10)
    scan_default_max_pages: int = Field(default=50, ge=1, le=1000)
    scan_default_max_depth: int = Field(default=3, ge=0, le=10)
    scan_request_budget: int = Field(default=250, ge=1, le=5000)
    scan_max_duration_seconds: int = Field(default=600, ge=10, le=7200)
    scan_user_agent: str = "VulnDrishti/0.1.0 (+authorized-security-assessment)"

    integration_timeout_seconds: float = Field(default=10.0, gt=0.5, le=60.0)
    integration_cache_ttl_seconds: int = Field(default=3600, ge=0, le=86400 * 7)
    integration_max_retries: int = Field(default=2, ge=0, le=5)

    nvd_enabled: bool = True
    nvd_api_key: str = ""

    # Note: crt.sh does NOT provide or require an API key (public keyless service).
    crtsh_enabled: bool = True
    crtsh_max_results: int = Field(default=100, ge=1, le=500)
    crtsh_rate_limit_rps: float = Field(default=0.5, gt=0.0, le=5.0)

    virustotal_enabled: bool = False
    virustotal_api_key: str = ""

    gemini_enabled: bool = False
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    ai_max_output_tokens: int = Field(default=1024, ge=128, le=8192)
    ai_timeout_seconds: float = Field(default=15.0, gt=0.5, le=120.0)

    @field_validator("local_lab_allowlist", mode="before")
    @classmethod
    def _parse_allowlist(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            return [item.strip().lower() for item in value.split(",") if item.strip()]
        return [str(item).strip().lower() for item in value if str(item).strip()]

    @model_validator(mode="after")
    def _validate_production_safety(self) -> RuntimeSettings:
        if self.flask_env == "production":
            weak_secrets = {
                "",
                "dev-secret-change-me",
                "replace-with-a-strong-random-32-plus-char-secret-key",
                "changeme",
            }
            if self.secret_key in weak_secrets or len(self.secret_key) < 24:
                raise ValueError(
                    "Production requires a strong SECRET_KEY of at least 24 characters."
                )
            if not self.admin_password_hash and self.admin_password in {
                "",
                "change-me-local-admin-password",
                "admin",
            }:
                raise ValueError(
                    "Production requires a strong ADMIN_PASSWORD_HASH or non-default password."
                )
        return self


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _is_vercel_runtime() -> bool:
    return os.getenv("VERCEL", "").strip().lower() in {"1", "true", "yes"}


def _default_sqlite_uri(is_vercel: bool = False) -> str:
    if is_vercel:
        instance_dir = Path(tempfile.gettempdir()) / "vulndrishti_instance"
    else:
        instance_dir = BASE_DIR / "instance"
    instance_dir.mkdir(parents=True, exist_ok=True)
    db_path = (instance_dir / "vulndrishti.db").as_posix()
    return f"sqlite:///{db_path}"


def _resolve_db_uri(raw_url: str | None, is_vercel: bool = False) -> str:
    if not raw_url:
        return _default_sqlite_uri(is_vercel=is_vercel)
    if raw_url.startswith("postgres://"):
        return "postgresql://" + raw_url.removeprefix("postgres://")
    if raw_url.startswith("sqlite:///") and not raw_url.startswith("sqlite:////"):
        rel_part = raw_url.removeprefix("sqlite:///")
        root = Path(tempfile.gettempdir()) if is_vercel else BASE_DIR
        target = (root / rel_part).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{target.as_posix()}"
    return raw_url


def build_runtime_settings(
    env_name: str | None = None,
    overrides: dict[str, object] | None = None,
) -> RuntimeSettings:
    """Load, validate, and register secrets for runtime configuration."""
    is_vercel = _is_vercel_runtime()
    resolved_env = (env_name or os.getenv("FLASK_ENV") or "development").strip().lower()
    if resolved_env not in {"development", "testing", "production"}:
        raise ConfigError(f"Unsupported FLASK_ENV value: {resolved_env!r}")

    default_secret = (
        "test-secret-key-not-for-prod-12345"
        if resolved_env == "testing"
        else "dev-secret-key-change-before-production"
    )
    default_report_dir = (
        str((Path(tempfile.gettempdir()) / "vulndrishti_reports").resolve())
        if is_vercel
        else str((BASE_DIR / "instance" / "reports").resolve())
    )

    payload: dict[str, object] = {
        "flask_env": resolved_env,
        "secret_key": os.getenv("SECRET_KEY", default_secret),
        "database_url": (
            "sqlite:///:memory:"
            if resolved_env == "testing"
            else _resolve_db_uri(os.getenv("DATABASE_URL"), is_vercel=is_vercel)
        ),
        "report_output_dir": os.getenv("REPORT_OUTPUT_DIR", default_report_dir),
        "admin_username": os.getenv("ADMIN_USERNAME", "admin"),
        "admin_password": os.getenv(
            "ADMIN_PASSWORD",
            "change-me-local-admin-password" if resolved_env != "production" else "",
        ),
        "admin_password_hash": os.getenv("ADMIN_PASSWORD_HASH", ""),
        "session_cookie_secure": _env_bool(
            "SESSION_COOKIE_SECURE", resolved_env == "production" or is_vercel
        ),
        "session_cookie_httponly": _env_bool("SESSION_COOKIE_HTTPONLY", True),
        "session_cookie_samesite": os.getenv("SESSION_COOKIE_SAMESITE", "Lax"),
        "data_retention_days": int(os.getenv("DATA_RETENTION_DAYS", "90")),
        "local_lab_mode": _env_bool("LOCAL_LAB_MODE", not is_vercel),
        "local_lab_allowlist": os.getenv("LOCAL_LAB_ALLOWLIST", "127.0.0.1,localhost"),
        "scan_default_profile": os.getenv("SCAN_DEFAULT_PROFILE", "passive"),
        "scan_request_timeout_seconds": float(
            os.getenv("SCAN_REQUEST_TIMEOUT_SECONDS", "10.0")
        ),
        "scan_max_redirects": int(os.getenv("SCAN_MAX_REDIRECTS", "5")),
        "scan_max_response_bytes": int(os.getenv("SCAN_MAX_RESPONSE_BYTES", "2097152")),
        "scan_rate_limit_rps": float(os.getenv("SCAN_RATE_LIMIT_RPS", "2.0")),
        "scan_max_concurrency": int(os.getenv("SCAN_MAX_CONCURRENCY", "2")),
        "scan_default_max_pages": int(
            os.getenv("SCAN_DEFAULT_MAX_PAGES", "10" if is_vercel else "50")
        ),
        "scan_default_max_depth": int(
            os.getenv("SCAN_DEFAULT_MAX_DEPTH", "1" if is_vercel else "3")
        ),
        "scan_request_budget": int(
            os.getenv("SCAN_REQUEST_BUDGET", "40" if is_vercel else "250")
        ),
        "scan_max_duration_seconds": int(
            os.getenv("SCAN_MAX_DURATION_SECONDS", "25" if is_vercel else "600")
        ),
        "scan_user_agent": os.getenv(
            "SCAN_USER_AGENT", "VulnDrishti/0.1.0 (+authorized-security-assessment)"
        ),
        "integration_timeout_seconds": float(os.getenv("INTEGRATION_TIMEOUT_SECONDS", "10.0")),
        "integration_cache_ttl_seconds": int(
            os.getenv("INTEGRATION_CACHE_TTL_SECONDS", "3600")
        ),
        "integration_max_retries": int(os.getenv("INTEGRATION_MAX_RETRIES", "2")),
        "nvd_enabled": _env_bool("NVD_ENABLED", True),
        "nvd_api_key": os.getenv("NVD_API_KEY", ""),
        "crtsh_enabled": _env_bool("CRTSH_ENABLED", True),
        "crtsh_max_results": int(os.getenv("CRTSH_MAX_RESULTS", "100")),
        "crtsh_rate_limit_rps": float(os.getenv("CRTSH_RATE_LIMIT_RPS", "0.5")),
        "virustotal_enabled": _env_bool("VIRUSTOTAL_ENABLED", False),
        "virustotal_api_key": os.getenv("VIRUSTOTAL_API_KEY", ""),
        "gemini_enabled": _env_bool("GEMINI_ENABLED", False),
        "gemini_api_key": os.getenv("GEMINI_API_KEY", ""),
        "gemini_model": os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
        "ai_max_output_tokens": int(os.getenv("AI_MAX_OUTPUT_TOKENS", "1024")),
        "ai_timeout_seconds": float(os.getenv("AI_TIMEOUT_SECONDS", "15.0")),
    }

    if overrides:
        payload.update(overrides)

    try:
        settings = RuntimeSettings.model_validate(payload)
    except Exception as exc:
        raise ConfigError(f"Invalid application configuration: {exc}") from exc

    # Register sensitive credentials so log filters always scrub them.
    for secret in (
        settings.secret_key,
        settings.admin_password,
        settings.admin_password_hash,
        settings.nvd_api_key,
        settings.virustotal_api_key,
        settings.gemini_api_key,
    ):
        register_runtime_secret(secret)

    return settings


def settings_to_flask_config(settings: RuntimeSettings) -> dict[str, object]:
    """Translate validated RuntimeSettings into Flask config dictionary."""
    return {
        "ENV": settings.flask_env,
        "TESTING": settings.flask_env == "testing",
        "DEBUG": settings.flask_env == "development",
        "SECRET_KEY": settings.secret_key,
        "SQLALCHEMY_DATABASE_URI": settings.database_url,
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        "WTF_CSRF_ENABLED": True,
        "WTF_CSRF_TIME_LIMIT": 3600,
        "SESSION_COOKIE_SECURE": settings.session_cookie_secure,
        "SESSION_COOKIE_HTTPONLY": settings.session_cookie_httponly,
        "SESSION_COOKIE_SAMESITE": settings.session_cookie_samesite,
        "REPORT_OUTPUT_DIR": settings.report_output_dir,
        "VULNDRISHTI_SETTINGS": settings,
    }
