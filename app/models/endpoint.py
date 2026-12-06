"""Discovered HTTP endpoint model."""

from __future__ import annotations

from datetime import UTC, datetime

from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Endpoint(db.Model):
    """Normalized endpoint discovered within approved scan scope."""

    __tablename__ = "endpoints"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    url = db.Column(db.String(1024), nullable=False)
    normalized_url = db.Column(db.String(1024), nullable=False, index=True)
    method = db.Column(db.String(16), nullable=False, default="GET")
    status_code = db.Column(db.Integer, nullable=True)
    content_type = db.Column(db.String(128), nullable=False, default="")
    source = db.Column(db.String(32), nullable=False, default="seed")
    depth = db.Column(db.Integer, nullable=False, default=0)
    headers_json = db.Column(db.JSON, nullable=False, default=dict)
    params_json = db.Column(db.JSON, nullable=False, default=list)
    forms_json = db.Column(db.JSON, nullable=False, default=list)
    discovered_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    scan = db.relationship("Scan", back_populates="endpoints")
