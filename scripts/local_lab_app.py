"""Intentionally vulnerable LOCAL LAB ONLY test application (127.0.0.1:5050).

NEVER expose this server to external networks or deploy it in production.
"""

from __future__ import annotations

import sqlite3

from flask import Flask, Response, redirect, request

lab_app = Flask(__name__)


def _init_lab_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO items (id, name) VALUES (1, 'Lab Notebook'), (2, 'Security Checklist')")
    conn.commit()
    return conn


_LAB_DB = _init_lab_db()


@lab_app.get("/")
def home() -> Response:
    html = """<!doctype html>
<html>
<head><title>VulnDrishti Local Lab</title></head>
<body>
  <h1>VulnDrishti Local Lab Fixture</h1>
  <p>Bound strictly to 127.0.0.1 for authorized local testing.</p>
  <nav>
    <a href="/search?q=hello">Reflected Search</a>
    <a href="/item?id=1">Item Lookup</a>
    <a href="/profile">Update Profile Form</a>
    <a href="/api/users/1">Sample Object API</a>
    <a href="/redirect?next=/">Safe Redirect Route</a>
  </nav>
</body>
</html>"""
    resp = Response(html, mimetype="text/html")
    resp.headers["Server"] = "Werkzeug/3.1.3 Python/3.12.10"
    resp.set_cookie("lab_session", "demo-session-token")
    return resp


@lab_app.get("/robots.txt")
def robots() -> Response:
    return Response("User-agent: *\nAllow: /\n", mimetype="text/plain")


@lab_app.get("/search")
def search() -> Response:
    q = request.args.get("q", "")
    # Intentionally unencoded reflection for local lab XSS demonstration only.
    html = f"<html><body><h1>Search Results</h1><p>Query: {q}</p></body></html>"
    return Response(html, mimetype="text/html")


@lab_app.get("/item")
def item() -> Response:
    item_id = request.args.get("id", "1")
    try:
        # Intentionally unparameterized query for local lab SQLi indicator demonstration only.
        cur = _LAB_DB.execute(f"SELECT id, name FROM items WHERE id = {item_id}")  # noqa: S608
        rows = cur.fetchall()
        body = f"<html><body><h1>Items</h1><p>{rows}</p></body></html>"
        return Response(body, mimetype="text/html")
    except sqlite3.OperationalError as exc:
        return Response(f"sqlite3.OperationalError: {exc}", status=500, mimetype="text/html")


@lab_app.route("/profile", methods=["GET", "POST"])
def profile() -> Response:
    html = """<html><body>
      <h1>Update Profile (Local Lab)</h1>
      <form method="post" action="/profile">
        <input type="text" name="display_name" value="Alice">
        <button type="submit">Save</button>
      </form>
    </body></html>"""
    return Response(html, mimetype="text/html")


@lab_app.get("/api/users/<int:user_id>")
def api_user(user_id: int) -> dict[str, object]:
    return {"id": user_id, "role": "lab_student", "note": "Synthetic local lab record"}


@lab_app.get("/redirect")
def lab_redirect() -> Response:
    target = request.args.get("next", "/")
    if target.startswith("/"):
        return redirect(target)
    if target.startswith("http://127.0.0.1"):
        return redirect(target)
    return redirect("/")


if __name__ == "__main__":
    lab_app.run(host="127.0.0.1", port=5050, debug=False)
