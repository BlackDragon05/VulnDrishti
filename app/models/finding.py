"""Finding and ScanEvent models."""

from __future__ import annotations

from datetime import UTC, datetime

from app.core.enums import Confidence, Severity, ValidationStatus
from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Finding(db.Model):
    """Normalized, deduplicated security finding with evidence, confidence, and validation status."""

    __tablename__ = "findings"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_id = db.Column(
        db.Integer,
        db.ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    fingerprint = db.Column(db.String(64), nullable=False, index=True)
    check_id = db.Column(db.String(64), nullable=False)
    title = db.Column(db.String(256), nullable=False)
    category = db.Column(db.String(64), nullable=False, index=True)
    severity = db.Column(
        db.String(24), nullable=False, default=Severity.INFORMATIONAL.value, index=True
    )
    confidence = db.Column(db.String(24), nullable=False, default=Confidence.MEDIUM.value)
    validation_status = db.Column(
        db.String(32), nullable=False, default=ValidationStatus.POTENTIAL.value
    )
    priority_score = db.Column(db.Float, nullable=False, default=0.0)
    priority_factors_json = db.Column(db.JSON, nullable=False, default=dict)

    endpoint_url = db.Column(db.String(1024), nullable=False)
    parameter = db.Column(db.String(128), nullable=False, default="")
    method = db.Column(db.String(16), nullable=False, default="GET")

    description = db.Column(db.Text, nullable=False, default="")
    impact = db.Column(db.Text, nullable=False, default="")
    remediation = db.Column(db.Text, nullable=False, default="")
    evidence_json = db.Column(db.JSON, nullable=False, default=dict)

    cwe_id = db.Column(db.String(32), nullable=False, default="")
    cve_ids_json = db.Column(db.JSON, nullable=False, default=list)
    cvss_vector = db.Column(db.String(128), nullable=False, default="")
    cvss_score = db.Column(db.Float, nullable=True)
    owasp_category = db.Column(db.String(128), nullable=False, default="")
    wstg_id = db.Column(db.String(64), nullable=False, default="")
    references_json = db.Column(db.JSON, nullable=False, default=list)

    first_seen = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    last_seen = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    is_false_positive = db.Column(db.Boolean, nullable=False, default=False)
    manual_review_notes = db.Column(db.Text, nullable=False, default="")

    scan = db.relationship("Scan", back_populates="findings")
    target = db.relationship("Target", back_populates="findings")
    ai_analyses = db.relationship(
        "AIAnalysis",
        back_populates="finding",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        db.Index("ix_findings_scan_severity", "scan_id", "severity"),
        db.Index("ix_findings_scan_fingerprint", "scan_id", "fingerprint"),
    )


class ScanEvent(db.Model):
    """Audit and diagnostic event emitted during scan execution."""

    __tablename__ = "scan_events"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    level = db.Column(db.String(16), nullable=False, default="info")
    event_type = db.Column(db.String(64), nullable=False, default="general")
    message = db.Column(db.Text, nullable=False)
    details_json = db.Column(db.JSON, nullable=False, default=dict)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    scan = db.relationship("Scan", back_populates="events")
