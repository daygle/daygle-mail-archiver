"""
Unit tests for the OAuth flow helpers (CSRF state round-trip and redirect URI
construction). No database or network access is required.

Run with:  python -m pytest tests/ -v
"""

import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet

API_DIR = Path(__file__).resolve().parent.parent / "api"
sys.path.insert(0, str(API_DIR))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret")

from src.routes import oauth  # noqa: E402
from src.utils import oauth_helpers  # noqa: E402
from src.utils.crypto import encrypt_password  # noqa: E402


class FakeRequest:
    def __init__(self, session=None, url_for_result="http://api:8000/oauth/gmail/callback/5"):
        self.session = session if session is not None else {}
        self._url_for_result = url_for_result

    def url_for(self, name, **kwargs):
        assert name == "gmail_oauth_callback"
        return self._url_for_result


# ---------------------------------------------------------------------------
# CSRF state
# ---------------------------------------------------------------------------


def test_state_round_trip():
    req = FakeRequest()
    state = oauth._new_oauth_state(req, "gmail", 5)
    assert oauth._verify_oauth_state(req, "gmail", 5, state) is True
    # State is single-use: a second attempt must fail
    assert oauth._verify_oauth_state(req, "gmail", 5, state) is False


def test_state_mismatch_rejected():
    req = FakeRequest()
    oauth._new_oauth_state(req, "gmail", 5)
    assert oauth._verify_oauth_state(req, "gmail", 5, "attacker-controlled") is False
    # The key is cleared even on mismatch
    assert oauth._verify_oauth_state(req, "gmail", 5, None) is False


def test_state_without_prior_start_rejected():
    assert oauth._verify_oauth_state(FakeRequest(), "gmail", 5, "anything") is False


def test_state_is_random():
    req = FakeRequest()
    assert oauth._new_oauth_state(req, "gmail", 5) != oauth._new_oauth_state(req, "gmail", 5)


# ---------------------------------------------------------------------------
# Redirect URI construction
# ---------------------------------------------------------------------------


def test_redirect_uri_uses_public_base_url(monkeypatch):
    monkeypatch.setattr(
        oauth,
        "get_config",
        lambda key, default=None: "https://archive.example.com" if key == "PUBLIC_BASE_URL" else default,
    )
    uri = oauth._build_redirect_uri(FakeRequest(), "gmail", 5)
    assert uri == "https://archive.example.com/oauth/gmail/callback/5"


def test_redirect_uri_falls_back_to_request_url(monkeypatch):
    monkeypatch.setattr(
        oauth,
        "get_config",
        lambda key, default=None: None if key == "PUBLIC_BASE_URL" else default,
    )
    req = FakeRequest(url_for_result="http://api:8000/oauth/gmail/callback/5")
    uri = oauth._build_redirect_uri(req, "gmail", 5)
    assert uri == "http://api:8000/oauth/gmail/callback/5"


# ---------------------------------------------------------------------------
# Scopes
# ---------------------------------------------------------------------------


def test_gmail_scope_includes_modify():
    # gmail.modify (not just readonly) is required to move processed messages
    # to Trash ("delete after processing").
    assert "gmail.modify" in oauth.GMAIL_SCOPE


def test_o365_scope_includes_readwrite():
    # Mail.ReadWrite (not just Mail.Read) is required to delete processed
    # messages via the Graph API.
    assert "Mail.ReadWrite" in oauth.O365_SCOPE
    assert "offline_access" in oauth.O365_SCOPE


def test_o365_callback_exchange_requests_write_scope(monkeypatch):
    """The callback must redeem the code with the same write scope that was
    requested at authorization time; a narrower scope yields an access token
    that cannot delete processed messages."""
    monkeypatch.setattr(
        oauth.PermissionChecker,
        "_load_user_permissions",
        lambda self: ["manage_fetch_accounts"],
    )
    captured = {}

    class _Mappings:
        def first(self):
            return {"oauth_client_id": "client", "oauth_client_secret": "secret"}

    class _Result:
        def mappings(self):
            return _Mappings()

    monkeypatch.setattr(oauth, "query", lambda sql, params=None: _Result())
    monkeypatch.setattr(oauth, "store_tokens", lambda *args: None)
    monkeypatch.setattr(oauth, "log", lambda *args, **kwargs: None)
    monkeypatch.setattr(oauth, "_build_redirect_uri", lambda req, prov, aid: "http://api:8000/oauth/o365/callback/5")

    def fake_post(url, data=None, timeout=None):
        captured["data"] = data
        resp = SimpleNamespace(status_code=200)
        resp.raise_for_status = lambda: None
        resp.json = lambda: {"access_token": "tok", "refresh_token": "rtok", "expires_in": 3600}
        return resp

    monkeypatch.setattr(oauth.requests, "post", fake_post)

    req = FakeRequest(session={"user_id": 1, "username": "u", "oauth_state_o365_5": "st"})
    resp = oauth.o365_oauth_callback(req, 5, code="CODE", state="st")

    assert resp.status_code == 303
    # The exchange must ask for the same write scope that was authorized,
    # never the narrower read-only one.
    assert captured["data"]["scope"] == oauth.O365_SCOPE
    assert captured["data"]["scope"] == "https://graph.microsoft.com/Mail.ReadWrite offline_access"


@pytest.mark.parametrize(
    "provider,action",
    [
        ("gmail", "start"),
        ("gmail", "callback"),
        ("o365", "start"),
        ("o365", "callback"),
    ],
)
def test_oauth_denied_without_permission(monkeypatch, provider, action):
    monkeypatch.setattr(oauth.PermissionChecker, "_load_user_permissions", lambda self: [])
    logs = []
    monkeypatch.setattr(oauth, "log", lambda *args: logs.append(args))

    def boom(*args, **kwargs):
        raise AssertionError("denied OAuth flow must not query the database or network")

    monkeypatch.setattr(oauth, "query", boom)
    monkeypatch.setattr(oauth.requests, "post", boom)

    req = FakeRequest(session={
        "user_id": 1,
        "username": "u",
        f"oauth_state_{provider}_5": "st",
    })
    handler = getattr(oauth, f"{provider}_oauth_{action}")
    if action == "callback":
        response = handler(req, 5, code="CODE", state="st")
    else:
        response = handler(req, 5)

    assert response.status_code == 303
    assert response.headers["location"] == "/dashboard"
    assert any("Unauthorized OAuth" in entry[2] for entry in logs)


def test_gmail_callback_sends_decrypted_client_secret(monkeypatch):
    monkeypatch.setattr(
        oauth.PermissionChecker,
        "_load_user_permissions",
        lambda self: ["manage_fetch_accounts"],
    )
    encrypted_secret = encrypt_password("real-client-secret")
    captured = {}

    class _Mappings:
        def first(self):
            return {"oauth_client_id": "client", "oauth_client_secret": encrypted_secret}

    class _Result:
        def mappings(self):
            return _Mappings()

    monkeypatch.setattr(oauth, "query", lambda sql, params=None: _Result())
    monkeypatch.setattr(oauth, "store_tokens", lambda *args: None)
    monkeypatch.setattr(oauth, "log", lambda *args, **kwargs: None)
    monkeypatch.setattr(oauth, "_build_redirect_uri", lambda req, prov, aid: "http://api:8000/oauth/gmail/callback/5")

    def fake_post(url, data=None, timeout=None):
        captured["data"] = data
        resp = SimpleNamespace(status_code=200)
        resp.raise_for_status = lambda: None
        resp.json = lambda: {"access_token": "tok", "refresh_token": "rtok", "expires_in": 3600}
        return resp

    monkeypatch.setattr(oauth.requests, "post", fake_post)

    req = FakeRequest(session={"user_id": 1, "username": "u", "oauth_state_gmail_5": "st"})
    resp = oauth.gmail_oauth_callback(req, 5, code="CODE", state="st")

    assert resp.status_code == 303
    assert captured["data"]["client_secret"] == "real-client-secret"


def test_reauthorising_without_a_new_refresh_token_keeps_the_stored_one(monkeypatch):
    """Google omits refresh_token on some re-authorisations; NULLing the stored
    one would silently stop the account when the access token expires."""
    captured = {}
    monkeypatch.setattr(
        oauth_helpers, "execute", lambda sql, params=None: captured.update(sql=sql, params=params)
    )

    oauth_helpers.store_tokens(5, "access", 3600, None)

    assert "COALESCE(:refresh_token, oauth_refresh_token)" in captured["sql"]
    assert captured["params"]["refresh_token"] is None


def test_failed_refresh_is_not_repeated(monkeypatch):
    posts = []
    account = {
        "oauth_client_id": "id",
        "oauth_client_secret": encrypt_password("secret"),
        "oauth_refresh_token": encrypt_password("revoked"),
    }
    result = SimpleNamespace(mappings=lambda: SimpleNamespace(first=lambda: account))
    monkeypatch.setattr(oauth_helpers, "query", lambda sql, params=None: result)
    monkeypatch.setattr(
        oauth_helpers.requests,
        "post",
        lambda *args, **kwargs: posts.append(kwargs) or SimpleNamespace(status_code=400, text="invalid_grant"),
    )

    assert oauth_helpers.refresh_o365_token(5) is None
    assert len(posts) == 1
