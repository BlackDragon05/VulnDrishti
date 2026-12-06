"""Shared pytest fixtures for VulnDrishti unit, integration, and security tests."""

from __future__ import annotations

import re

import httpx
import pytest
from app import create_app
from app.core.security import clear_runtime_secrets
from app.extensions import db


def extract_csrf_token(html_text: str) -> str:
    """Extract Flask-WTF CSRF hidden input token from an HTML response."""
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html_text)
    return match.group(1) if match else ""


@pytest.fixture()
def app(tmp_path):
    """Create isolated Flask app instance backed by in-memory SQLite."""
    clear_runtime_secrets()
    report_dir = tmp_path / "reports"
    flask_app = create_app(
        env_name="testing",
        config_overrides={
            "database_url": "sqlite:///:memory:",
            "report_output_dir": str(report_dir),
            "admin_username": "admin",
            "admin_password": "test-admin-password-123",
            "local_lab_mode": True,
            "local_lab_allowlist": ["127.0.0.1", "localhost"],
            "nvd_enabled": True,
            "crtsh_enabled": True,
            "virustotal_enabled": False,
            "gemini_enabled": False,
        },
    )
    yield flask_app
    with flask_app.app_context():
        db.session.remove()
        db.drop_all()
    clear_runtime_secrets()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def auth_client(client):
    """Authenticated test client using a valid session and real CSRF login flow."""
    login_page = client.get("/login")
    token = extract_csrf_token(login_page.get_data(as_text=True))
    resp = client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": "admin",
            "password": "test-admin-password-123",
        },
        follow_redirects=False,
    )
    assert resp.status_code in {302, 200}
    return client


@pytest.fixture()
def csrf_token(auth_client):
    """Return a valid CSRF token bound to the authenticated test session."""
    page = auth_client.get("/targets")
    return extract_csrf_token(page.get_data(as_text=True))


def make_mock_transport(handler) -> httpx.MockTransport:
    """Create an httpx.MockTransport wrapping a request->Response handler."""
    return httpx.MockTransport(handler)


def build_lab_mock_transport() -> httpx.MockTransport:
    """Simulated multi-page local-lab web application transport for fast integration tests."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        query = dict(request.url.params)
        url_str = str(request.url)

        if path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /search\nDisallow: /logout\n")
        if path == "/sitemap.xml":
            return httpx.Response(
                200,
                text="<urlset><url><loc>http://127.0.0.1:5050/item?id=1</loc></url></urlset>",
                headers={"Content-Type": "application/xml"},
            )
        if path == "/":
            html = """<!doctype html><html><head><title>Lab Home</title>
            <script src="/static/jquery-3.5.1.min.js"></script></head><body>
            <a href="/search?q=hello">Search</a>
            <a href="/profile">Profile</a>
            <a href="/logout">Logout</a>
            <a href="https://evil-external.example.com/phish">External Link</a>
            <a href="/redirect-offsite">Offsite Redirect</a>
            <form method="post" action="/profile"><input type="text" name="bio"></form>
            </body></html>"""
            return httpx.Response(
                200,
                text=html,
                headers={
                    "Content-Type": "text/html",
                    "Server": "Werkzeug/3.1.3 Python/3.12.10",
                    "Set-Cookie": "lab_sess=secret-token-value; Path=/",
                },
            )
        if path == "/redirect-offsite":
            return httpx.Response(
                302,
                headers={"Location": "https://attacker.example.com/steal"},
            )
        if path == "/search":
            q = query.get("q", "")
            return httpx.Response(
                200,
                text=f"<html><body><h1>Search</h1><p>Result for: {q}</p></body></html>",
                headers={"Content-Type": "text/html"},
            )
        if path == "/item":
            item_id = query.get("id", "1")
            if "'" in item_id:
                return httpx.Response(
                    500,
                    text="sqlite3.OperationalError: unrecognized token: \"'\"",
                    headers={"Content-Type": "text/html"},
                )
            if "1=2" in item_id:
                return httpx.Response(
                    200,
                    text="<html><body>No items found</body></html>",
                    headers={"Content-Type": "text/html"},
                )
            return httpx.Response(
                200,
                text="<html><body>Item #1: Lab Notebook (detailed description padding " + ("x" * 90) + ")</body></html>",
                headers={"Content-Type": "text/html"},
            )
        if path == "/profile":
            return httpx.Response(
                200,
                text='<html><body><form method="post" action="/profile"><input name="bio"></form></body></html>',
                headers={"Content-Type": "text/html"},
            )
        if path == "/redirect":
            nxt = query.get("next", "/")
            return httpx.Response(302, headers={"Location": nxt})
        if path == "/__vd_redirect_probe":
            return httpx.Response(200, text="Probe landed", headers={"Content-Type": "text/html"})

        return httpx.Response(404, text=f"Not found: {url_str}", headers={"Content-Type": "text/html"})

    return httpx.MockTransport(handler)
