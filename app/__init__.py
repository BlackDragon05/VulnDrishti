"""Flask application factory for VulnDrishti."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

import click
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request
from sqlalchemy import event
from sqlalchemy.engine import Engine
from werkzeug.exceptions import HTTPException

from app.config import build_runtime_settings, settings_to_flask_config
from app.core.enums import UserRole
from app.core.exceptions import VulnDrishtiError
from app.core.logging import configure_logging
from app.core.security import redact_secrets
from app.extensions import csrf, db, migrate
from app.integrations.manager import IntegrationManager
from app.routes.api import api_bp
from app.routes.auth import auth_bp, ensure_default_admin, get_current_user
from app.routes.dashboard import dashboard_bp
from app.scanner.jobs import LocalThreadJobRunner
from app.services.ai_service import AIService
from app.services.threat_intelligence_service import ThreatIntelligenceService

logger = logging.getLogger(__name__)


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection: Any, _connection_record: Any) -> None:
    """Ensure SQLite enforces ON DELETE CASCADE foreign key constraints."""
    module_name = type(dbapi_connection).__module__
    if "sqlite" in module_name:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def create_app(
    env_name: str | None = None,
    config_overrides: dict[str, Any] | None = None,
) -> Flask:
    """Create and configure the VulnDrishti Flask application."""
    load_dotenv(override=False)

    settings = build_runtime_settings(env_name=env_name, overrides=config_overrides)
    configure_logging("DEBUG" if settings.flask_env == "development" else "INFO")

    flask_app = Flask(__name__, instance_relative_config=True)
    flask_app.config.from_mapping(settings_to_flask_config(settings))

    Path(flask_app.config["REPORT_OUTPUT_DIR"]).mkdir(parents=True, exist_ok=True)

    db.init_app(flask_app)
    migrate.init_app(flask_app, db)
    csrf.init_app(flask_app)

    # Register blueprints.
    flask_app.register_blueprint(auth_bp)
    flask_app.register_blueprint(dashboard_bp)
    flask_app.register_blueprint(api_bp)

    # Attach non-request-bound services.
    job_runner = LocalThreadJobRunner()
    integration_manager = IntegrationManager(settings)
    threat_intel_service = ThreatIntelligenceService(
        integration_manager, cache_ttl_seconds=settings.integration_cache_ttl_seconds
    )
    ai_service = AIService(
        gemini_enabled=settings.gemini_enabled,
        gemini_api_key=settings.gemini_api_key,
        gemini_model=settings.gemini_model,
        max_output_tokens=settings.ai_max_output_tokens,
        timeout_seconds=settings.ai_timeout_seconds,
    )
    flask_app.extensions["job_runner"] = job_runner
    flask_app.extensions["integration_manager"] = integration_manager
    flask_app.extensions["threat_intel_service"] = threat_intel_service
    flask_app.extensions["ai_service"] = ai_service

    # Initialize schema tables & sync non-secret provider metadata (unless generating migrations).
    if os.getenv("VULNDRISHTI_SKIP_AUTO_CREATE_ALL") != "1":
        with flask_app.app_context():
            import app.models  # noqa: F401 - ensure all models register with SQLAlchemy metadata

            db.create_all()
            ensure_default_admin(
                settings.admin_username,
                settings.admin_password,
                settings.admin_password_hash,
            )
            threat_intel_service.sync_provider_configs(
                ai_enabled=settings.gemini_enabled,
                ai_key_configured=bool(settings.gemini_api_key.strip()),
                ai_model=settings.gemini_model,
            )

    @flask_app.context_processor
    def _inject_template_globals() -> dict[str, Any]:
        return {
            "current_user": get_current_user(),
            "app_version": "0.1.0",
        }

    @flask_app.after_request
    def _add_security_headers(response: Any) -> Any:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
            "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'",
        )
        return response

    @flask_app.errorhandler(VulnDrishtiError)
    def _handle_domain_error(exc: VulnDrishtiError) -> Any:
        msg = redact_secrets(str(exc))
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "error": {
                            "code": exc.error_code,
                            "message": msg,
                            "status": exc.status_code,
                        }
                    }
                ),
                exc.status_code,
            )
        return (
            render_template(
                "errors/error.html",
                status_code=exc.status_code,
                title=exc.error_code.replace("_", " ").title(),
                message=msg,
            ),
            exc.status_code,
        )

    @flask_app.errorhandler(HTTPException)
    def _handle_http_error(exc: HTTPException) -> Any:
        status = exc.code or 500
        msg = redact_secrets(exc.description or "Request error.")
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "error": {
                            "code": exc.name.lower().replace(" ", "_"),
                            "message": msg,
                            "status": status,
                        }
                    }
                ),
                status,
            )
        return (
            render_template(
                "errors/error.html",
                status_code=status,
                title=exc.name,
                message=msg,
            ),
            status,
        )

    @flask_app.errorhandler(Exception)
    def _handle_unexpected_error(exc: Exception) -> Any:
        logger.exception("Unhandled application error")
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "error": {
                            "code": "internal_server_error",
                            "message": "An unexpected internal error occurred.",
                            "status": 500,
                        }
                    }
                ),
                500,
            )
        return (
            render_template(
                "errors/error.html",
                status_code=500,
                title="Internal Server Error",
                message="An unexpected error occurred. Details were logged safely.",
            ),
            500,
        )

    @flask_app.cli.command("create-user")
    @click.option("--username", prompt=True, help="Username for the local user account.")
    @click.option(
        "--email",
        default="",
        help="Optional email address for the local user account.",
    )
    @click.option(
        "--password",
        prompt=True,
        hide_input=True,
        confirmation_prompt=False,
        help="Password for the local user account.",
    )
    @click.option(
        "--role",
        type=click.Choice([r.value for r in UserRole], case_sensitive=False),
        default=UserRole.ANALYST.value,
        show_default=True,
        help="Role assigned to the user account.",
    )
    @click.option(
        "--update",
        is_flag=True,
        default=False,
        help="Update password and role if the user already exists.",
    )
    def create_user_cli(
        username: str, email: str, password: str, role: str, update: bool
    ) -> None:
        """Create or update a local VulnDrishti operator account."""
        from app.models.user import User

        clean_user = username.strip()
        clean_email = email.strip().lower() or None
        if not clean_user:
            raise click.ClickException("Username cannot be empty.")
        if not password:
            raise click.ClickException("Password cannot be empty.")

        existing = User.query.filter_by(username=clean_user).first()
        if existing is not None:
            if not update:
                raise click.ClickException(f"User '{clean_user}' already exists.")
            existing.set_password(password)
            existing.role = role.lower()
            if clean_email is not None:
                existing.email = clean_email
            existing.is_active = True
            db.session.commit()
            click.echo(f"Updated user '{clean_user}' with role '{existing.role}'.")
            return

        new_user = User(
            username=clean_user,
            email=clean_email,
            role=role.lower(),
            is_active=True,
        )
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()
        click.echo(f"Created user '{clean_user}' with role '{new_user.role}'.")

    logger.info("VulnDrishti app initialized (env=%s)", settings.flask_env)
    return flask_app
