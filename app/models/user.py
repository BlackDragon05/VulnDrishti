"""User model for local dashboard authentication (RBAC-ready)."""

from __future__ import annotations

from datetime import UTC, datetime

from werkzeug.security import check_password_hash, generate_password_hash

from app.core.enums import UserRole
from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(UTC)


class User(db.Model):
    """Local dashboard operator account."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=True, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(32), nullable=False, default=UserRole.ADMINISTRATOR.value)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)

    def has_role(self, *roles: UserRole | str) -> bool:
        allowed = {r.value if isinstance(r, UserRole) else str(r) for r in roles}
        return self.role in allowed
