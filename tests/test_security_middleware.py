"""Tests for CSRF protection and session-version revocation middleware."""

import asyncio
import json
import os
import sys
import urllib.parse
from http.cookies import SimpleCookie
from pathlib import Path

from cryptography.fernet import Fernet
from fastapi import FastAPI, Request
from starlette.applications import Starlette
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse
from starlette.routing import Route

API_DIR = Path(__file__).resolve().parent.parent / "api"
sys.path.insert(0, str(API_DIR))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret")

from src.routes import login as login_mod  # noqa: E402
from src.utils import security_middleware as mw  # noqa: E402
from src.utils.security_middleware import SecurityMiddleware  # noqa: E402


class FakeResult:
    def __init__(self, rows):
        self._rows = rows

    def mappings(self):
        return self

    def first(self):
        return self._rows[0] if self._rows else None


async def _asgi_request(app, method, path, headers=None, body=b"", cookie=""):
    out_headers = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    if cookie:
        out_headers.append((b"cookie", cookie.encode()))
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": out_headers,
        "client": ("testclient", 123),
        "server": ("testserver", 80),
    }
    messages = []
    body_sent = False

    async def receive():
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    await app(scope, receive, send)

    status = next(m["status"] for m in messages if m["type"] == "http.response.start")
    response_headers = [
        (name.decode(), value.decode())
        for name, value in next(m["headers"] for m in messages if m["type"] == "http.response.start")
    ]
    response_body = b"".join(
        m.get("body", b"") for m in messages if m["type"] == "http.response.body"
    )
    return status, response_headers, response_body


def _call(app, method, path, **kwargs):
    return asyncio.run(_asgi_request(app, method, path, **kwargs))


def _cookie_header(headers) -> str:
    jar = SimpleCookie()
    for name, value in headers:
        if name.lower() == "set-cookie":
            jar.load(value)
    return "; ".join(f"{key}={morsel.value}" for key, morsel in jar.items())


def _build_csrf_app():
    async def token_page(request):
        return JSONResponse({"token": request.session.get("csrf_token")})

    async def submit(request):
        body = await request.body()
        return JSONResponse({"ok": True, "body": body.decode("utf-8")})

    async def api_submit(request):
        return JSONResponse({"ok": True})

    inner = Starlette(
        routes=[
            Route("/token", token_page),
            Route("/submit", submit, methods=["POST"]),
            Route("/api/submit", api_submit, methods=["POST"]),
        ]
    )
    return SessionMiddleware(SecurityMiddleware(inner), secret_key="test", same_site="lax")


def test_csrf_requires_matching_header_or_form_token_and_preserves_body():
    app = _build_csrf_app()
    status, headers, body = _call(app, "GET", "/token")
    assert status == 200
    token = json.loads(body)["token"]
    cookie = _cookie_header(headers)
    assert token and cookie

    status, _, _ = _call(
        app,
        "POST",
        "/submit",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=b"x=1",
        cookie=cookie,
    )
    assert status == 403

    status, _, _ = _call(
        app,
        "POST",
        "/submit",
        headers={"X-CSRF-Token": "wrong-token", "content-type": "application/x-www-form-urlencoded"},
        body=b"x=1",
        cookie=cookie,
    )
    assert status == 403

    payload = b"x=1&y=2"
    status, _, body = _call(
        app,
        "POST",
        "/submit",
        headers={"X-CSRF-Token": token, "content-type": "application/x-www-form-urlencoded"},
        body=payload,
        cookie=cookie,
    )
    assert status == 200
    assert json.loads(body)["body"] == payload.decode("utf-8")

    form_body = urllib.parse.urlencode({"csrf_token": token, "foo": "bar"}).encode()
    status, _, body = _call(
        app,
        "POST",
        "/submit",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=form_body,
        cookie=cookie,
    )
    assert status == 200
    # Reading the form token in middleware must not consume the route body.
    assert json.loads(body)["body"] == form_body.decode("utf-8")

    status, _, body = _call(
        app,
        "POST",
        "/api/submit",
        headers={"content-type": "application/json"},
        body=b"{}",
        cookie=cookie,
    )
    assert status == 403
    assert "CSRF" in json.loads(body)["error"]


def test_session_version_mismatch_redirects_to_login(monkeypatch):
    async def login_set(request):
        request.session["user_id"] = 1
        request.session["username"] = "tester"
        request.session["session_version"] = 0
        return JSONResponse({"ok": True})

    async def dashboard(request):
        return JSONResponse({"ok": True})

    inner = Starlette(
        routes=[
            Route("/login", login_set),
            Route("/dashboard", dashboard),
        ]
    )
    app = SessionMiddleware(SecurityMiddleware(inner), secret_key="test", same_site="lax")

    status, headers, _ = _call(app, "GET", "/login")
    assert status == 200
    cookie = _cookie_header(headers)

    monkeypatch.setattr(mw, "session_is_current", lambda user_id, version: False)
    status, headers, _ = _call(app, "GET", "/dashboard", cookie=cookie)
    assert status == 303
    assert dict((k.lower(), v) for k, v in headers)["location"] == "/login"

    monkeypatch.setattr(mw, "session_is_current", lambda user_id, version: True)
    status, _, _ = _call(app, "GET", "/dashboard", cookie=cookie)
    assert status == 200


def test_session_is_current_compares_versions(monkeypatch):
    monkeypatch.setattr(
        mw,
        "query",
        lambda sql, params=None: FakeResult([{"session_version": 2}]),
    )
    assert mw.session_is_current(1, 2) is True
    assert mw.session_is_current(1, 1) is False

    monkeypatch.setattr(mw, "query", lambda sql, params=None: FakeResult([]))
    assert mw.session_is_current(1, 2) is False


def test_session_check_fails_closed_on_db_error(monkeypatch):
    def boom(sql, params=None):
        raise RuntimeError("db down")

    monkeypatch.setattr(mw, "query", boom)
    assert mw.session_is_current(1, 2) is False


def test_logout_requires_post_with_csrf_token(monkeypatch):
    monkeypatch.setattr(mw, "session_is_current", lambda user_id, version: True)

    async def set_session(request: Request):
        request.session["user_id"] = 1
        request.session["username"] = "tester"
        request.session["session_version"] = 0
        return JSONResponse({"ok": True})

    async def token_page(request: Request):
        return JSONResponse({"token": request.session.get(mw.CSRF_SESSION_KEY)})

    inner = FastAPI()
    inner.add_api_route("/set-session", set_session, methods=["GET"])
    inner.add_api_route("/token", token_page, methods=["GET"])
    inner.include_router(login_mod.router)
    app = SessionMiddleware(SecurityMiddleware(inner), secret_key="test", same_site="lax")

    _, headers, _ = _call(app, "GET", "/set-session")
    cookie = _cookie_header(headers)
    _, _, token_body = _call(app, "GET", "/token", cookie=cookie)
    token = json.loads(token_body)["token"]

    # GET logout is no longer allowed.
    status, _, _ = _call(app, "GET", "/logout", cookie=cookie)
    assert status == 405

    # POST logout without a token is rejected by CSRF middleware.
    status, _, _ = _call(app, "POST", "/logout", cookie=cookie)
    assert status == 403

    status, headers, _ = _call(
        app,
        "POST",
        "/logout",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=urllib.parse.urlencode({"csrf_token": token}).encode(),
        cookie=cookie,
    )
    assert status == 303
    assert dict((k.lower(), v) for k, v in headers)["location"] == "/login"
