"""Small request/session helpers shared by the route modules."""
import ipaddress
import logging

from fastapi import Request

from .config import get_config

logger = logging.getLogger(__name__)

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


def _parse_address(value: str):
    """The IP address in ``value`` (a port is allowed), or None when it is not one."""
    value = value.strip()
    if value.startswith("["):  # [IPv6] or [IPv6]:port
        value = value[1:].partition("]")[0]
    elif value.count(":") == 1:  # IPv4:port
        value = value.partition(":")[0]
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def _load_trusted_proxies() -> list:
    """The networks in TRUSTED_PROXIES (comma-separated addresses or CIDR ranges)."""
    networks = []
    for entry in (get_config("TRUSTED_PROXIES") or "").split(","):
        if not entry.strip():
            continue
        try:
            networks.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError:
            logger.warning("Ignoring invalid trusted_proxies entry: %s", entry.strip())
    return networks


_trusted_proxies = _load_trusted_proxies()


def get_client_ip(request: Request) -> str:
    """The visitor's address.

    Anyone can send an X-Forwarded-For header, so it only counts when the
    connection comes from a trusted proxy. Proxies append to the header, so it is
    read from the right, up to the first address that is not a trusted proxy.
    """
    if not request.client:
        return "unknown"
    address = _parse_address(request.client.host)
    if address is None:
        return request.client.host
    hops = ",".join(request.headers.getlist("X-Forwarded-For")).split(",")
    while hops and any(address in network for network in _trusted_proxies):
        previous = _parse_address(hops.pop())
        if previous is None:
            break
        address = previous
    return str(address)


def set_language(request: Request, language) -> None:
    """Store a UI language in the session, ignoring unsupported values."""
    if language in SUPPORTED_LANGUAGES:
        request.session["language"] = language


def apply_language_param(request: Request) -> None:
    """Honour ``?lang=xx`` on pages that are shown before login."""
    set_language(request, request.query_params.get("lang"))
