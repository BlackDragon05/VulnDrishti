"""Integration configuration and cached threat-intelligence models."""

from __future__ import annotations

from datetime import UTC, datetime

from app.core.enums import IntegrationAuthMode
from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(UTC)


class IntegrationConfig(db.Model):
    """Provider status metadata.

    Stores ONLY boolean ``key_configured`` and non-secret operational metadata.
    API keys are never stored in plain text or exposed to browser code.
    For keyless services like crt.sh, ``auth_mode`` is ``none`` and no key is needed.
    """

    __tablename__ = "integration_configs"

    id = db.Column(db.Integer, primary_key=True)
    provider_name = db.Column(db.String(64), unique=True, nullable=False, index=True)
    display_name = db.Column(db.String(128), nullable=False)
    category = db.Column(db.String(32), nullable=False, default="threat_intel")
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    auth_mode = db.Column(
        db.String(24), nullable=False, default=IntegrationAuthMode.REQUIRED.value
    )
    key_configured = db.Column(db.Boolean, nullable=False, default=False)
    status = db.Column(db.String(32), nullable=False, default="untested")
    last_checked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    last_success_at = db.Column(db.DateTime(timezone=True), nullable=True)
    last_error = db.Column(db.Text, nullable=False, default="")
    rate_limit_note = db.Column(db.String(256), nullable=False, default="")
    docs_url = db.Column(db.String(512), nullable=False, default="")
    terms_notice = db.Column(db.Text, nullable=False, default="")
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )


class IntelligenceRecord(db.Model):
    """Cached and provenance-tracked external intelligence enrichment record."""

    __tablename__ = "intelligence_records"

    id = db.Column(db.Integer, primary_key=True)
    provider = db.Column(db.String(64), nullable=False, index=True)
    indicator_type = db.Column(db.String(64), nullable=False)
    indicator_value = db.Column(db.String(512), nullable=False, index=True)

    target_id = db.Column(
        db.Integer,
        db.ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    finding_id = db.Column(
        db.Integer,
        db.ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )

    match_confidence = db.Column(db.String(24), nullable=False, default="low")
    result_json = db.Column(db.JSON, nullable=False, default=dict)
    source_url = db.Column(db.String(1024), nullable=False, default="")
    retrieved_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)

    __table_args__ = (
        db.Index(
            "ix_intel_lookup",
            "provider",
            "indicator_type",
            "indicator_value",
        ),
    )
