"""OAuth2 routes for Gmail and Office 365 integration"""
import secrets
import urllib.parse
from dataclasses import dataclass

import requests
from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from ..utils.db import query
from ..utils.logger import log
from ..utils.crypto import decrypt_oauth_secret
from ..utils.config import get_config
from ..utils.oauth_helpers import TOKEN_URLS, store_tokens
from ..utils.permissions import PermissionChecker, PERMISSIONS
from ..utils.web import flash, require_login

router = APIRouter()

# Scopes must cover the operations the worker performs. gmail.readonly / Mail.Read
# only permit reading; "delete after processing" moves messages to Trash (Gmail)
# or deletes them (Graph), which require write scopes.
GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.modify"
O365_SCOPE = "https://graph.microsoft.com/Mail.ReadWrite offline_access"


@dataclass(frozen=True)
class _Provider:
    key: str
    label: str
    authorize_url: str
    token_url: str
    scope: str
    authorize_params: dict
    token_params: dict


_GMAIL = _Provider(
    key="gmail",
    label="Gmail",
    authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
    token_url=TOKEN_URLS["gmail"],
    scope=GMAIL_SCOPE,
    # Google only returns a refresh token for offline access with fresh consent.
    authorize_params={"access_type": "offline", "prompt": "consent"},
    token_params={},
)
_O365 = _Provider(
    key="o365",
    label="Office 365",
    authorize_url="https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    token_url=TOKEN_URLS["o365"],
    scope=O365_SCOPE,
    authorize_params={"response_mode": "query"},
    token_params={"scope": O365_SCOPE},
)


def _has_manage_fetch_accounts(request: Request) -> bool:
    """Only users who may manage fetch accounts may run OAuth flows."""
    try:
        return PermissionChecker(request).has_permission(PERMISSIONS["manage_fetch_accounts"])
    except Exception:
        return False


def _build_redirect_uri(request: Request, provider: str, account_id: int) -> str:
    """Build the OAuth redirect URI for the callback.

    Uses PUBLIC_BASE_URL when configured so the URI matches what is registered
    in Google/Azure even when the API runs behind a reverse proxy (otherwise
    request.url_for reflects the internal scheme/host and the callback URI
    mismatch causes OAuth to fail).
    """
    public_base = (get_config("PUBLIC_BASE_URL") or "").rstrip("/")
    if public_base:
        return f"{public_base}/oauth/{provider}/callback/{account_id}"
    return str(request.url_for(f"{provider}_oauth_callback", account_id=account_id))


def _new_oauth_state(request: Request, provider: str, account_id: int) -> str:
    """Generate a CSRF state token and stash it in the session."""
    state = secrets.token_urlsafe(32)
    request.session[f"oauth_state_{provider}_{account_id}"] = state
    return state


def _verify_oauth_state(request: Request, provider: str, account_id: int, state) -> bool:
    """Verify the state echoed back by the provider matches the one we sent."""
    expected = request.session.pop(f"oauth_state_{provider}_{account_id}", None)
    return bool(expected and state and secrets.compare_digest(expected, state))


def _denied(request: Request, action: str):
    """Redirect response when the user may not run OAuth flows, else ``None``."""
    if not require_login(request):
        return RedirectResponse("/login", status_code=303)
    if not _has_manage_fetch_accounts(request):
        log("warning", "OAuth", f"Unauthorized OAuth {action} attempt by user_id={request.session.get('user_id')}")
        return RedirectResponse("/dashboard", status_code=303)
    return None


def _back_to_accounts(request: Request, message: str, category: str = "error") -> RedirectResponse:
    flash(request, message, category)
    return RedirectResponse("/fetch-accounts", status_code=303)


def _load_credentials(account_id: int):
    return query(
        "SELECT oauth_client_id, oauth_client_secret FROM fetch_accounts WHERE id = :id",
        {"id": account_id}
    ).mappings().first()


def _start(request: Request, provider: _Provider, account_id: int) -> RedirectResponse:
    """Send the user to the provider's consent page."""
    denied = _denied(request, "access")
    if denied:
        return denied

    account = _load_credentials(account_id)
    if not account or not account["oauth_client_id"] or not account["oauth_client_secret"]:
        return _back_to_accounts(request, "OAuth Client ID and Secret must be configured for this account")

    username = request.session.get("username", "unknown")
    log("info", "OAuth", f"User '{username}' initiated {provider.label} OAuth for account {account_id}", "")

    params = {
        "client_id": account["oauth_client_id"],
        "redirect_uri": _build_redirect_uri(request, provider.key, account_id),
        "response_type": "code",
        "scope": provider.scope,
        "state": _new_oauth_state(request, provider.key, account_id),
        **provider.authorize_params,
    }
    return RedirectResponse(f"{provider.authorize_url}?{urllib.parse.urlencode(params)}")


def _finish(request: Request, provider: _Provider, account_id: int, code, error, state) -> RedirectResponse:
    """Redeem the authorisation code and store the account's tokens."""
    denied = _denied(request, "callback")
    if denied:
        return denied

    # Verify state first (and always clear it) so forged callbacks and provider
    # error responses cannot bypass CSRF protection.
    if not _verify_oauth_state(request, provider.key, account_id, state):
        log("warning", "OAuth", f"OAuth state mismatch for {provider.label} account {account_id}")
        return _back_to_accounts(
            request, "OAuth authorisation failed: state verification failed. Please try again."
        )
    if error:
        return _back_to_accounts(request, f"OAuth error: {error}")
    if not code:
        return _back_to_accounts(request, "No authorisation code received")

    account = _load_credentials(account_id)
    if not account:
        return _back_to_accounts(request, "Account not found")

    data = {
        "code": code,
        "client_id": account["oauth_client_id"],
        "client_secret": decrypt_oauth_secret(account["oauth_client_secret"]),
        "redirect_uri": _build_redirect_uri(request, provider.key, account_id),
        "grant_type": "authorization_code",
        **provider.token_params,
    }

    try:
        response = requests.post(provider.token_url, data=data, timeout=30)
        response.raise_for_status()
        token_data = response.json()

        access_token = token_data.get("access_token")
        if not access_token:
            raise ValueError(f"No access token received from {provider.label}")
        store_tokens(
            account_id, access_token, token_data.get("expires_in", 3600), token_data.get("refresh_token"),
        )
    except requests.exceptions.Timeout:
        log("error", "OAuth", f"{provider.label} OAuth timeout for account {account_id}", "")
        return _back_to_accounts(request, "OAuth request timed out. Please try again.")
    except requests.exceptions.RequestException as e:
        log("error", "OAuth", f"{provider.label} OAuth request failed for account {account_id}: {str(e)}", "")
        return _back_to_accounts(request, "OAuth request failed. Please check your credentials and try again.")
    except Exception as e:
        log("error", "OAuth", f"{provider.label} OAuth error for account {account_id}: {str(e)}", "")
        return _back_to_accounts(request, "OAuth authorisation failed. Please try again.")

    username = request.session.get("username", "unknown")
    log("info", "OAuth", f"User '{username}' successfully completed {provider.label} OAuth for account {account_id}", "")
    return _back_to_accounts(request, f"{provider.label} OAuth authorisation successful!", "success")


@router.get("/oauth/gmail/start/{account_id}")
def gmail_oauth_start(request: Request, account_id: int):
    """Initiate Gmail OAuth flow"""
    return _start(request, _GMAIL, account_id)


@router.get("/oauth/gmail/callback/{account_id}")
def gmail_oauth_callback(request: Request, account_id: int, code: str = None, error: str = None, state: str = None):
    """Handle Gmail OAuth callback"""
    return _finish(request, _GMAIL, account_id, code, error, state)


@router.get("/oauth/o365/start/{account_id}")
def o365_oauth_start(request: Request, account_id: int):
    """Initiate Office 365 OAuth flow"""
    return _start(request, _O365, account_id)


@router.get("/oauth/o365/callback/{account_id}")
def o365_oauth_callback(request: Request, account_id: int, code: str = None, error: str = None, state: str = None):
    """Handle Office 365 OAuth callback"""
    return _finish(request, _O365, account_id, code, error, state)
