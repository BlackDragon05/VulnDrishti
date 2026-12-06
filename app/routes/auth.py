"""Authentication helpers and local login routes (RBAC-ready)."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime
from functools import wraps
from typing import Any

from flask import (
    Blueprint,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import func

from app.core.enums import UserRole
from app.extensions import db
from app.models.user import User

auth_bp = Blueprint("auth", __name__)

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def get_current_user() -> User | None:
    """Resolve currently authenticated local user from session."""
    if hasattr(g, "_current_user"):
        return g._current_user
    uid = session.get("user_id")
    user = db.session.get(User, uid) if uid else None
    if user is not None and not user.is_active:
        user = None
    g._current_user = user
    return user


def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Protect dashboard and API routes from unauthenticated access."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = get_current_user()
        if user is None:
            if request.path.startswith("/api/"):
                return (
                    jsonify(
                        {
                            "error": {
                                "code": "authentication_required",
                                "message": "Authentication required.",
                                "status": 401,
                            }
                        }
                    ),
                    401,
                )
            return redirect(url_for("auth.login", next=request.path))
        return fn(*args, **kwargs)

    return wrapper


def role_required(*roles: UserRole | str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """RBAC decorator ready for multi-user role expansion."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        @login_required
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = get_current_user()
            if user is None or not user.has_role(*roles):
                if request.path.startswith("/api/"):
                    return (
                        jsonify(
                            {
                                "error": {
                                    "code": "forbidden",
                                    "message": "Insufficient role permissions.",
                                    "status": 403,
                                }
                            }
                        ),
                        403,
                    )
                return render_template(
                    "errors/error.html",
                    status_code=403,
                    title="Access Denied",
                    message="Your account role is not authorized for this action.",
                ), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def ensure_default_admin(username: str, raw_password: str, password_hash: str) -> None:
    """Ensure local admin user exists using configured credentials without logging secrets."""
    user = User.query.filter_by(username=username).first()
    if user is None:
        user = User(username=username, role=UserRole.ADMINISTRATOR.value, is_active=True)
        if password_hash:
            user.password_hash = password_hash
        else:
            user.set_password(raw_password or "change-me-local-admin-password")
        db.session.add(user)
        db.session.commit()


@auth_bp.route("/login", methods=["GET", "POST"])
def login() -> Any:
    if get_current_user() is not None:
        return redirect(url_for("dashboard.overview"))

    if request.method == "POST":
        ident = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if "@" in ident:
            user = User.query.filter(func.lower(User.email) == ident.lower()).first()
        else:
            user = User.query.filter_by(username=ident).first()
        if user is not None and user.is_active and user.check_password(password):
            session.clear()
            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role
            user.last_login_at = datetime.now(UTC)
            db.session.commit()
            next_url = request.args.get("next", "")
            # Safe local relative redirect only (prevent open redirect on login).
            if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("dashboard.overview"))

        flash("Invalid username or password.", "error")

    return render_template("auth/login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register() -> Any:
    if get_current_user() is not None:
        return redirect(url_for("dashboard.overview"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        if not _USERNAME_RE.match(username):
            flash(
                "Username must be 3-64 characters (letters, numbers, '.', '-', or '_').",
                "error",
            )
            return render_template("auth/register.html", username=username, email=email), 400

        if not email or not _EMAIL_RE.match(email) or len(email) > 255:
            flash("A valid email address is required.", "error")
            return render_template("auth/register.html", username=username, email=email), 400

        if len(password) < 6:
            flash("Password must be at least 6 characters.", "error")
            return render_template("auth/register.html", username=username, email=email), 400

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("auth/register.html", username=username, email=email), 400

        if User.query.filter(func.lower(User.username) == username.lower()).first() is not None:
            flash("An account with that username already exists.", "error")
            return render_template("auth/register.html", username=username, email=email), 400

        if User.query.filter(func.lower(User.email) == email).first() is not None:
            flash("An account with that email address already exists.", "error")
            return render_template("auth/register.html", username=username, email=email), 400

        # Self-registration always creates a normal 'analyst' account (never administrator).
        new_user = User(
            username=username,
            email=email,
            role=UserRole.ANALYST.value,
            is_active=True,
            last_login_at=datetime.now(UTC),
        )
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()

        session.clear()
        session["user_id"] = new_user.id
        session["username"] = new_user.username
        session["role"] = new_user.role
        flash(f"Account created. Welcome, {new_user.username}!", "success")
        return redirect(url_for("dashboard.overview"))

    return render_template("auth/register.html", username="", email="")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout() -> Any:
    session.clear()
    flash("Signed out safely.", "info")
    return redirect(url_for("auth.login"))
