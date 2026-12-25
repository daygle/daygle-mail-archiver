"""Small request/session helpers shared by the route modules."""
from fastapi import Request

SUPPORTED_LANGUAGES = ("en", "es", "fr", "de", "zh")

# The session (flash included) lives in a signed cookie, and browsers drop
# cookies over about 4 KB, which would log the user out.
_MAX_FLASH_LENGTH = 500


def require_login(request: Request) -> bool:
    """Whether the request carries a logged-in session."""
    return "user_id" in request.session


def flash(request: Request, message, category: str = "info") -> None:
    """Queue a message for the next rendered page.

    ``message`` is text, or a ready-made ``{"message": ..., "type": ...}`` dict.
    """
    payload = dict(message) if isinstance(message, dict) else {"message": message, "type": category}
    text = str(payload.get("message", ""))
    if len(text) > _MAX_FLASH_LENGTH:
        payload["message"] = text[:_MAX_FLASH_LENGTH - 1] + "…"
    request.session["flash"] = payload


def get_client_ip(request: Request) -> str:
    """Client address, taken from X-Forwarded-For when a proxy provides it."""
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if forwarded:
        return forwarded
    return request.client.host if request.client else "unknown"


def set_language(request: Request, language) -> None:
    """Store a UI language in the session, ignoring unsupported values."""
    if language in SUPPORTED_LANGUAGES:
        request.session["language"] = language


def apply_language_param(request: Request) -> None:
    """Honour ``?lang=xx`` on pages that are shown before login."""
    set_language(request, request.query_params.get("lang"))
