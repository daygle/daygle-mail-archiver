"""Session security middleware: CSRF protection and session revocation."""
import hmac
import logging
import secrets
import tempfile
from urllib.parse import unquote_plus

from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.datastructures import Headers

from .db import query

try:
    try:
        import python_multipart as multipart
        from python_multipart.multipart import parse_options_header
    except ModuleNotFoundError:  # pragma: no cover
        import multipart
        from multipart.multipart import parse_options_header
except ModuleNotFoundError:  # pragma: no cover
    multipart = None
    parse_options_header = None

CSRF_SESSION_KEY = "csrf_token"
CSRF_HEADER_NAME = "X-CSRF-Token"
CSRF_FORM_FIELD = "csrf_token"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Spool large form bodies to disk. Keep a hard cap so an unauthenticated request
# cannot fill memory or disk indefinitely before CSRF validation runs.
_CSRF_SPOOL_MAX_MEMORY = 1024 * 1024
_CSRF_REPLAY_CHUNK_SIZE = 64 * 1024
_CSRF_MAX_FORM_BODY_SIZE = 512 * 1024 * 1024
_CSRF_MAX_FORM_PARTS = 1000
_CSRF_MAX_TOKEN_BYTES = 4096
_SpooledTemporaryFile = tempfile.SpooledTemporaryFile

_SESSION_CHECK_SKIP_PATHS = (
    "/login",
    "/setup",
    "/logout",
    "/forgot-password",
    "/reset-password",
    "/static",
    "/health",
)


class _BodyTooLarge(Exception):
    pass


class _TooManyFormParts(Exception):
    pass


def ensure_csrf_token(session) -> str:
    """Return the session CSRF token, creating one when missing."""
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


class _ReplayReceive:
    """Replay a spooled request body, then delegate to the original receive."""

    def __init__(self, spool, length: int, original_receive):
        self._spool = spool
        self._length = length
        self._original_receive = original_receive
        self._started = False
        self._done = False

    async def __call__(self):
        if not self._started:
            self._started = True
            self._spool.seek(0)

        if not self._done:
            chunk = self._spool.read(_CSRF_REPLAY_CHUNK_SIZE)
            if chunk:
                more = self._spool.tell() < self._length
                if not more:
                    self._done = True
                return {"type": "http.request", "body": chunk, "more_body": more}
            self._done = True
            return {"type": "http.request", "body": b"", "more_body": False}

        # A streaming response may listen for a client disconnect after the
        # request body is complete. Pass those calls to the real receive channel.
        return await self._original_receive()


class _UrlencodedTokenExtractor:
    """Extract only the csrf_token field while parsing urlencoded form data."""

    def __init__(self):
        self.token = None
        self._name = bytearray()
        self._value = bytearray()
        self._name_overflow = False
        self._value_overflow = False
        self._is_token_field = None
        self._field_count = 0

    def on_field_start(self):
        self._field_count += 1
        if self._field_count > _CSRF_MAX_FORM_PARTS:
            raise _TooManyFormParts()
        self._name = bytearray()
        self._value = bytearray()
        self._name_overflow = False
        self._value_overflow = False
        self._is_token_field = None

    def on_field_name(self, data, start, end):
        if self._name_overflow:
            return
        chunk = data[start:end]
        if len(self._name) + len(chunk) > 64:
            self._name_overflow = True
            self._name.clear()
            return
        self._name.extend(chunk)

    def _resolve_field_name(self):
        if self._is_token_field is None:
            try:
                name = unquote_plus(self._name.decode("latin-1"))
                self._is_token_field = name == CSRF_FORM_FIELD
            except Exception:
                self._is_token_field = False

    def on_field_data(self, data, start, end):
        if self.token is not None or self._name_overflow or self._value_overflow:
            return
        self._resolve_field_name()
        if not self._is_token_field:
            return
        chunk = data[start:end]
        if len(self._value) + len(chunk) > _CSRF_MAX_TOKEN_BYTES:
            self._value_overflow = True
            self._value.clear()
            return
        self._value.extend(chunk)

    def on_field_end(self):
        if self.token is not None or self._name_overflow or self._value_overflow:
            return
        self._resolve_field_name()
        if not self._is_token_field:
            return
        try:
            self.token = unquote_plus(self._value.decode("latin-1"))
        except Exception:
            self.token = None


class _MultipartTokenExtractor:
    """Extract only the csrf_token part while streaming multipart form data."""

    def __init__(self):
        self.token = None
        self._header_name = bytearray()
        self._header_value = bytearray()
        self._disposition = None
        self._current_is_token = False
        self._value = bytearray()
        self._value_overflow = False
        self._part_count = 0

    def on_part_begin(self):
        self._part_count += 1
        if self._part_count > _CSRF_MAX_FORM_PARTS:
            raise _TooManyFormParts()
        self._header_name = bytearray()
        self._header_value = bytearray()
        self._disposition = None
        self._current_is_token = False
        self._value = bytearray()
        self._value_overflow = False

    def on_header_field(self, data, start, end):
        if len(self._header_name) < 256:
            self._header_name.extend(data[start:end])

    def on_header_value(self, data, start, end):
        if (
            bytes(self._header_name).lower() == b"content-disposition"
            and len(self._header_value) < 1024
        ):
            self._header_value.extend(data[start:end])

    def on_header_end(self):
        if bytes(self._header_name).lower() == b"content-disposition":
            self._disposition = bytes(self._header_value)
        self._header_name = bytearray()
        self._header_value = bytearray()

    def on_headers_finished(self):
        if not self._disposition or parse_options_header is None:
            self._current_is_token = False
            return
        try:
            _, options = parse_options_header(self._disposition)
            self._current_is_token = options.get(b"name") == b"csrf_token"
        except Exception:
            self._current_is_token = False

    def on_part_data(self, data, start, end):
        if self.token is not None or not self._current_is_token or self._value_overflow:
            return
        chunk = data[start:end]
        if len(self._value) + len(chunk) > _CSRF_MAX_TOKEN_BYTES:
            self._value_overflow = True
            self._value.clear()
            return
        self._value.extend(chunk)

    def on_part_end(self):
        if self._current_is_token and self.token is None and not self._value_overflow:
            try:
                self.token = self._value.decode("latin-1")
            except Exception:
                self.token = None
        self._current_is_token = False
        self._value = bytearray()

    def on_end(self):
        pass


async def _spool_body(receive):
    """Write the request body to a spooled file and return it with its length."""
    spool = _SpooledTemporaryFile(max_size=_CSRF_SPOOL_MAX_MEMORY, mode="w+b")
    length = 0
    try:
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                break
            chunk = message.get("body", b"")
            if chunk:
                spool.write(chunk)
                length += len(chunk)
                if length > _CSRF_MAX_FORM_BODY_SIZE:
                    raise _BodyTooLarge()
            if not message.get("more_body", False):
                break
        spool.flush()
        return spool, length
    except Exception:
        spool.close()
        raise


def _content_length_too_large(headers) -> bool:
    value = headers.get("content-length")
    if not value:
        return False
    try:
        return int(value) > _CSRF_MAX_FORM_BODY_SIZE
    except (TypeError, ValueError):
        return False


def _extract_form_token(scope, spool, length: int):
    """Stream the spooled form body and return only the csrf_token value."""
    if multipart is None:
        return None

    headers = Headers(scope=scope)
    content_type = headers.get("content-type", "")
    lower_content_type = content_type.lower()

    try:
        if "multipart/form-data" in lower_content_type:
            if parse_options_header is None:
                return None
            _, params = parse_options_header(content_type)
            boundary = params.get(b"boundary")
            if not boundary:
                return None
            extractor = _MultipartTokenExtractor()
            parser = multipart.MultipartParser(
                boundary,
                {
                    "on_part_begin": extractor.on_part_begin,
                    "on_part_data": extractor.on_part_data,
                    "on_part_end": extractor.on_part_end,
                    "on_header_field": extractor.on_header_field,
                    "on_header_value": extractor.on_header_value,
                    "on_header_end": extractor.on_header_end,
                    "on_headers_finished": extractor.on_headers_finished,
                    "on_end": extractor.on_end,
                },
            )
        elif "application/x-www-form-urlencoded" in lower_content_type:
            extractor = _UrlencodedTokenExtractor()
            parser = multipart.QuerystringParser(
                {
                    "on_field_start": extractor.on_field_start,
                    "on_field_name": extractor.on_field_name,
                    "on_field_data": extractor.on_field_data,
                    "on_field_end": extractor.on_field_end,
                }
            )
        else:
            return None

        spool.seek(0)
        remaining = length
        while remaining > 0:
            chunk = spool.read(min(_CSRF_REPLAY_CHUNK_SIZE, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            parser.write(chunk)
        parser.finalize()
        return extractor.token
    except Exception:
        return None


def _body_too_large_response(path: str):
    if path.startswith("/api/"):
        return JSONResponse({"error": "Request body too large"}, status_code=413)
    return HTMLResponse("Request body too large", status_code=413)


def _is_session_check_skipped(path: str) -> bool:
    return any(
        path == prefix or path.startswith(prefix + "/")
        for prefix in _SESSION_CHECK_SKIP_PATHS
    )


def session_is_current(user_id, session_version) -> bool:
    """Return whether the session belongs to an enabled user and is not revoked."""
    try:
        row = query(
            "SELECT session_version FROM users WHERE id = :id AND enabled",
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
        spool = None

        try:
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
                    if _content_length_too_large(headers):
                        response = _body_too_large_response(path)
                        return await response(scope, receive, send)

                    try:
                        spool, length = await _spool_body(receive)
                    except _BodyTooLarge:
                        response = _body_too_large_response(path)
                        return await response(scope, receive, send)

                    downstream_receive = _ReplayReceive(spool, length, receive)
                    supplied = _extract_form_token(scope, spool, length)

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
        finally:
            if spool is not None:
                spool.close()
