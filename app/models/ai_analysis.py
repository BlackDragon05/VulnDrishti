"""AI analysis model storing structured AI outputs separate from scanner evidence."""

from __future__ import annotations

from datetime import UTC, datetime

from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(UTC)


class AIAnalysis(db.Model):
    """Schema-validated AI explanation or executive scan summary."""

    __tablename__ = "ai_analyses"

    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(
        db.Integer,
        db.ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    scope_type = db.Column(db.String(32), nullable=False, default="finding")
    provider = db.Column(db.String(64), nullable=False, default="offline_fallback")
    model = db.Column(db.String(128), nullable=False, default="rule_based_v1")
    structured_output_json = db.Column(db.JSON, nullable=False, default=dict)
    analysis_version = db.Column(db.String(32), nullable=False, default="1.0")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    finding = db.relationship("Finding", back_populates="ai_analyses")
    scan = db.relationship("Scan", back_populates="ai_analyses")
