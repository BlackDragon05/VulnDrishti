"""Target asset model representing an authorized web application target."""

from __future__ import annotations

from datetime import UTC, datetime

from app.core.enums import ScopeMode
from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Target(db.Model):
    """Registered web application target with explicit scope and criticality metadata."""

    __tablename__ = "targets"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    base_url = db.Column(db.String(512), nullable=False, index=True)
    scope_mode = db.Column(
        db.String(32), nullable=False, default=ScopeMode.AUTHORIZED_REMOTE.value
    )
    allow_subdomains = db.Column(db.Boolean, nullable=False, default=False)
    path_allowlist_json = db.Column(db.JSON, nullable=False, default=list)
    path_denylist_json = db.Column(db.JSON, nullable=False, default=list)
    asset_criticality = db.Column(db.String(24), nullable=False, default="medium")
    data_sensitivity = db.Column(db.String(24), nullable=False, default="internal")
    notes = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    scans = db.relationship(
        "Scan",
        back_populates="target",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="Scan.created_at.desc()",
    )
    findings = db.relationship(
        "Finding",
        back_populates="target",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
