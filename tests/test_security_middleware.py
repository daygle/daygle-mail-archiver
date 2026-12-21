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
from starlette.responses import JSONResponse, StreamingResponse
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


async def _asgi_request(app, method, path, headers=None, body=b"", cookie="", hold_receive_open=False):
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
        if hold_receive_open:
            await asyncio.Event().wait()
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

    async def stream(request):
        await request.form()

        async def chunks():
            yield b"chunk-one"
            yield b"chunk-two"

        return StreamingResponse(chunks(), media_type="application/octet-stream")

    inner = Starlette(
        routes=[
            Route("/token", token_page),
            Route("/submit", submit, methods=["POST"]),
            Route("/api/submit", api_submit, methods=["POST"]),
            Route("/stream", stream, methods=["POST"]),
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


def test_urlencoded_field_name_is_decoded_before_token_collection():
    app = _build_csrf_app()
    _, headers, body = _call(app, "GET", "/token")
    token = json.loads(body)["token"]
    cookie = _cookie_header(headers)
    form_body = f"csrf%5Ftoken={urllib.parse.quote(token, safe='')}&foo=bar".encode()

    status, _, body = _call(
        app,
        "POST",
        "/submit",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=form_body,
        cookie=cookie,
    )

    assert status == 200
    assert json.loads(body)["body"] == form_body.decode("utf-8")


def test_multipart_part_count_limit_rejects_large_form(monkeypatch):
    monkeypatch.setattr(mw, "_CSRF_MAX_FORM_PARTS", 4)
    app = _build_csrf_app()
    _, headers, body = _call(app, "GET", "/token")
    token = json.loads(body)["token"]
    cookie = _cookie_header(headers)
    boundary = "----dayglelimitboundary"

    def build_form(extra_parts):
        parts = [
            f"--{boundary}\r\n"
            "Content-Disposition: form-data; name=\"csrf_token\"\r\n\r\n"
            f"{token}\r\n"
        ]
        for index in range(extra_parts):
            parts.append(
                f"--{boundary}\r\n"
                f"Content-Disposition: form-data; name=\"f{index}\"\r\n\r\n"
                "x\r\n"
            )
        parts.append(f"--{boundary}--\r\n")
        return "".join(parts).encode()

    headers_out = {"content-type": f"multipart/form-data; boundary={boundary}"}
    status, _, _ = _call(
        app,
        "POST",
        "/submit",
        headers=headers_out,
        body=build_form(3),
        cookie=cookie,
    )
    assert status == 200

    status, _, _ = _call(
        app,
        "POST",
        "/submit",
        headers=headers_out,
        body=build_form(4),
        cookie=cookie,
    )
    assert status == 403


def test_urlencoded_field_count_limit_rejects_large_form(monkeypatch):
    monkeypatch.setattr(mw, "_CSRF_MAX_FORM_PARTS", 3)
    app = _build_csrf_app()
    _, headers, body = _call(app, "GET", "/token")
    token = json.loads(body)["token"]
    cookie = _cookie_header(headers)

    def build_form(extra_fields):
        fields = {"csrf_token": token}
        for index in range(extra_fields):
            fields[f"f{index}"] = "x"
        return urllib.parse.urlencode(fields).encode()

    status, _, _ = _call(
        app,
        "POST",
        "/submit",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=build_form(2),
        cookie=cookie,
    )
    assert status == 200

    status, _, _ = _call(
        app,
        "POST",
        "/submit",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=build_form(3),
        cookie=cookie,
    )
    assert status == 403


def test_session_middleware_wraps_permission_refresh():
    from starlette.middleware.sessions import SessionMiddleware  # noqa: E402
    from src import app as app_module  # noqa: E402

    stack = app_module.app.user_middleware
    session_index = next(
        index for index, middleware in enumerate(stack)
        if middleware.cls is SessionMiddleware
    )
    refresh_index = next(
        index for index, middleware in enumerate(stack)
        if getattr(middleware.kwargs.get("dispatch"), "__name__", "") == "update_last_seen"
    )
    assert session_index < refresh_index


def test_csrf_form_post_streaming_response_survives_replay():
    app = _build_csrf_app()
    _, headers, body = _call(app, "GET", "/token")
    token = json.loads(body)["token"]
    cookie = _cookie_header(headers)
    form_body = urllib.parse.urlencode({"csrf_token": token}).encode()

    status, _, body = _call(
        app,
        "POST",
        "/stream",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=form_body,
        cookie=cookie,
        hold_receive_open=True,
    )

    assert status == 200
    assert body == b"chunk-onechunk-two"


def test_large_multipart_form_body_spools_to_disk(monkeypatch):
    rolled_states = []
    real_spool = mw._SpooledTemporaryFile

    class RecordingSpool(real_spool):
        def close(self):
            rolled_states.append(bool(getattr(self, "_rolled", False)))
            super().close()

    monkeypatch.setattr(mw, "_CSRF_SPOOL_MAX_MEMORY", 64)
    monkeypatch.setattr(mw, "_CSRF_REPLAY_CHUNK_SIZE", 512)
    monkeypatch.setattr(mw, "_SpooledTemporaryFile", RecordingSpool)

    app = _build_csrf_app()
    _, headers, body = _call(app, "GET", "/token")
    token = json.loads(body)["token"]
    cookie = _cookie_header(headers)

    boundary = "----dayglecsrfboundary"
    payload = "x" * 4096
    form_body = (
        f"--{boundary}\r\n"
        "Content-Disposition: form-data; name=\"file\"; filename=\"big.bin\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
        f"{payload}\r\n"
        f"--{boundary}\r\n"
        "Content-Disposition: form-data; name=\"csrf_token\"\r\n\r\n"
        f"{token}\r\n"
        f"--{boundary}--\r\n"
    ).encode()

    status, _, body = _call(
        app,
        "POST",
        "/submit",
        headers={"content-type": f"multipart/form-data; boundary={boundary}"},
        body=form_body,
        cookie=cookie,
    )

    assert status == 200
    assert json.loads(body)["body"] == form_body.decode("utf-8")
    assert rolled_states and all(rolled_states)


def test_oversized_form_body_is_rejected(monkeypatch):
    monkeypatch.setattr(mw, "_CSRF_MAX_FORM_BODY_SIZE", 128)
    app = _build_csrf_app()
    _, headers, body = _call(app, "GET", "/token")
    token = json.loads(body)["token"]
    cookie = _cookie_header(headers)
    form_body = urllib.parse.urlencode(
        {"csrf_token": token, "blob": "x" * 512}
    ).encode()

    status, _, _ = _call(
        app,
        "POST",
        "/submit",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=form_body,
        cookie=cookie,
    )

    assert status == 413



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
