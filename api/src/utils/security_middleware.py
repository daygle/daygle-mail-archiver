"""Session security middleware: CSRF protection and session revocation."""
import hmac
import logging
import secrets

from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.datastructures import Headers
from starlette.requests import Request

from .db import query

CSRF_SESSION_KEY = "csrf_token"
CSRF_HEADER_NAME = "X-CSRF-Token"
CSRF_FORM_FIELD = "csrf_token"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_SESSION_CHECK_SKIP_PATHS = (
    "/login",
    "/setup",
    "/logout",
    "/forgot-password",
    "/reset-password",
    "/static",
    "/health",
)


def ensure_csrf_token(session) -> str:
    """Return the session CSRF token, creating one when missing."""
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


class _ReplayReceive:
    """ASGI receive callable that replays an already-buffered request body."""

    def __init__(self, body: bytes):
        self._body = body
        self._sent = False

    async def __call__(self):
        if not self._sent:
            self._sent = True
            return {"type": "http.request", "body": self._body, "more_body": False}
        return {"type": "http.disconnect"}


async def _read_body(receive) -> bytes:
    chunks = []
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunks.append(message.get("body", b""))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _extract_form_token(scope, body: bytes):
    """Parse a buffered form body and return its CSRF token field."""
    try:
        request = Request(scope, _ReplayReceive(body))
        form = await request.form()
        return form.get(CSRF_FORM_FIELD)
    except Exception:
        return None


def _is_session_check_skipped(path: str) -> bool:
    return any(
        path == prefix or path.startswith(prefix + "/")
        for prefix in _SESSION_CHECK_SKIP_PATHS
    )


def session_is_current(user_id, session_version) -> bool:
    """Return whether the session version matches the user's current version."""
    try:
        row = query(
            "SELECT session_version FROM users WHERE id = :id",
            {"id": user_id},
        ).mappings().first()
    except Exception as exc:
        # Fail closed: a session must not remain valid when revocation status
        # cannot be checked.
        logging.error(f"Session validation failed for user {user_id}: {exc}")
        return False

    if not row:
        return False
    try:
        return int(row.get("session_version") or 0) == int(session_version or 0)
    except (TypeError, ValueError):
        return False


class SecurityMiddleware:
    """Validate CSRF tokens and reject sessions revoked by a password change."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        session = scope.get("session")
        path = scope.get("path", "")

        if session is None or path.startswith("/static/"):
            return await self.app(scope, receive, send)

        token = ensure_csrf_token(session)
        method = scope.get("method", "GET").upper()
        downstream_receive = receive

        if method in UNSAFE_METHODS:
            headers = Headers(scope=scope)
            supplied = headers.get(CSRF_HEADER_NAME)
            content_type = headers.get("content-type", "").lower()

            if (
                not supplied
                and (
                    "application/x-www-form-urlencoded" in content_type
                    or "multipart/form-data" in content_type
                )
            ):
                body = await _read_body(receive)
                downstream_receive = _ReplayReceive(body)
                supplied = await _extract_form_token(scope, body)

            if not supplied or not hmac.compare_digest(str(supplied), str(token)):
                if path.startswith("/api/"):
                    response = JSONResponse(
                        {"error": "Invalid or missing CSRF token"},
                        status_code=403,
                    )
                else:
                    response = HTMLResponse(
                        "Invalid or missing CSRF token",
                        status_code=403,
                    )
                return await response(scope, downstream_receive, send)

        user_id = session.get("user_id")
        if user_id and not _is_session_check_skipped(path):
            if not session_is_current(user_id, session.get("session_version", 0)):
                session.clear()
                if path.startswith("/api/"):
                    response = JSONResponse(
                        {"error": "Session expired. Please log in again."},
                        status_code=401,
                    )
                else:
                    response = RedirectResponse("/login", status_code=303)
                return await response(scope, downstream_receive, send)

        return await self.app(scope, downstream_receive, send)
