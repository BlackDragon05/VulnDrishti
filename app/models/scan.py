"""Scan model capturing execution state, scope snapshot, and authorization audit record."""

from __future__ import annotations

from datetime import UTC, datetime

from app.core.enums import ScanProfile, ScanStatus
from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Scan(db.Model):
    """Individual security assessment run linked to an authorized Target."""

    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    target_id = db.Column(
        db.Integer,
        db.ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    status = db.Column(
        db.String(32), nullable=False, default=ScanStatus.PENDING.value, index=True
    )
    profile = db.Column(db.String(32), nullable=False, default=ScanProfile.PASSIVE.value)
    scope_json = db.Column(db.JSON, nullable=False, default=dict)
    enabled_checks_json = db.Column(db.JSON, nullable=False, default=list)

    # Server-enforced authorization audit record (never optional).
    authorized_confirmed = db.Column(db.Boolean, nullable=False, default=False)
    authorized_by = db.Column(db.String(64), nullable=False, default="admin")
    authorized_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    acknowledgement_checklist_json = db.Column(db.JSON, nullable=False, default=dict)
    acknowledgement_notes = db.Column(db.Text, nullable=False, default="")

    # Live progress and runtime bounds.
    progress = db.Column(db.Integer, nullable=False, default=0)
    pages_crawled = db.Column(db.Integer, nullable=False, default=0)
    queue_size = db.Column(db.Integer, nullable=False, default=0)
    requests_sent = db.Column(db.Integer, nullable=False, default=0)
    scanner_version = db.Column(db.String(32), nullable=False, default="0.1.0")
    error_summary = db.Column(db.Text, nullable=False, default="")

    started_at = db.Column(db.DateTime(timezone=True), nullable=True)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    target = db.relationship("Target", back_populates="scans")
    endpoints = db.relationship(
        "Endpoint",
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    findings = db.relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    events = db.relationship(
        "ScanEvent",
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="ScanEvent.created_at.asc()",
    )
    ai_analyses = db.relationship(
        "AIAnalysis",
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        db.CheckConstraint(
            "authorized_confirmed = 1",
            name="ck_scans_authorization_confirmed",
        ),
    )
