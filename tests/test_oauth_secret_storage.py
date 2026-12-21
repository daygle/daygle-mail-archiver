"""Regression tests for encrypted fetch_accounts.oauth_client_secret storage."""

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

from src.routes import fetch_accounts  # noqa: E402
from src.utils import crypto, oauth_helpers  # noqa: E402


class FakeResult:
    def __init__(self, rows):
        self._rows = rows

    def mappings(self):
        return self

    def all(self):
        return self._rows

    def first(self):
        return self._rows[0] if self._rows else None


class _FakeURL:
    path = "/fetch-accounts"


def _req():
    session = {"user_id": 1, "username": "tester"}
    return SimpleNamespace(session=session, scope={"session": session}, url=_FakeURL())


class _FakeConn:
    def __init__(self):
        self.calls = []

    def execute(self, sql, params=None):
        self.calls.append((str(sql), params))
        return SimpleNamespace(rowcount=1)


class _FakeTxn:
    def __init__(self):
        self.conn = _FakeConn()

    def __enter__(self):
        return self.conn

    def __exit__(self, exc_type, exc, tb):
        return False


def test_oauth_secret_encrypt_round_trip_and_legacy_fallback():
    plain = "client-secret"
    encrypted = crypto.encrypt_password(plain)

    assert encrypted != plain
    assert crypto.decrypt_oauth_secret(encrypted) == plain
    assert crypto.decrypt_oauth_secret(plain) == plain
    assert crypto.decrypt_oauth_secret(None) is None


def test_create_account_encrypts_oauth_client_secret(monkeypatch):
    captured = {}
    monkeypatch.setattr(fetch_accounts, "request_gettext", lambda request: (lambda s: s))
    monkeypatch.setattr(fetch_accounts, "log", lambda *a, **k: None)

    def fake_query(sql, params=None):
        captured["params"] = params
        return FakeResult([])

    monkeypatch.setattr(fetch_accounts, "query", fake_query)

    response = fetch_accounts.create_account(
        _req(),
        name="gmail-account",
        account_type="gmail",
        host="",
        port=993,
        username="",
        password="",
        use_ssl=True,
        require_starttls=False,
        poll_interval_seconds=300,
        delete_after_processing=False,
        expunge_deleted=False,
        enabled=True,
        oauth_client_id="client-id",
        oauth_client_secret="plain-client-secret",
    )

    assert response.status_code == 303
    stored = captured["params"]["oauth_client_secret"]
    assert stored != "plain-client-secret"
    assert crypto.decrypt_oauth_secret(stored) == "plain-client-secret"


def test_update_account_encrypts_oauth_client_secret(monkeypatch):
    txn = _FakeTxn()
    current = {
        "name": "gmail-account",
        "account_type": "gmail",
        "host": "",
        "port": 993,
        "username": "",
        "use_ssl": True,
        "require_starttls": False,
        "poll_interval_seconds": 300,
        "delete_after_processing": False,
        "expunge_deleted": False,
        "enabled": True,
        "oauth_client_id": "client-id",
    }
    monkeypatch.setattr(fetch_accounts, "request_gettext", lambda request: (lambda s: s))
    monkeypatch.setattr(fetch_accounts, "log", lambda *a, **k: None)
    monkeypatch.setattr(fetch_accounts, "query", lambda sql, params=None: FakeResult([current]))
    monkeypatch.setattr(fetch_accounts, "transaction", lambda: txn)

    response = fetch_accounts.update_account(
        _req(),
        5,
        name="gmail-account",
        account_type="gmail",
        host="",
        port=993,
        username="",
        password="",
        use_ssl=True,
        require_starttls=False,
        poll_interval_seconds=300,
        delete_after_processing=False,
        expunge_deleted=False,
        enabled=True,
        oauth_client_id="client-id",
        oauth_client_secret="new-client-secret",
    )

    assert response.status_code == 303
    assert txn.conn.calls
    stored = txn.conn.calls[0][1]["oauth_client_secret"]
    assert stored != "new-client-secret"
    assert crypto.decrypt_oauth_secret(stored) == "new-client-secret"


@pytest.mark.parametrize("function_name", ["refresh_gmail_token", "refresh_o365_token"])
@pytest.mark.parametrize("legacy_plaintext", [False, True])
def test_refresh_functions_decrypt_oauth_client_secret(monkeypatch, function_name, legacy_plaintext):
    client_secret = "refresh-client-secret"
    stored_secret = client_secret if legacy_plaintext else crypto.encrypt_password(client_secret)
    account = {
        "oauth_client_id": "client-id",
        "oauth_client_secret": stored_secret,
        "oauth_refresh_token": crypto.encrypt_password("refresh-token"),
    }
    captured = {}

    def fake_post(url, data=None, timeout=None):
        captured["data"] = data
        response = SimpleNamespace(status_code=200, text="")
        response.json = lambda: {"access_token": "new-access", "expires_in": 3600}
        return response

    monkeypatch.setattr(oauth_helpers, "query", lambda sql, params=None: FakeResult([account]))
    monkeypatch.setattr(oauth_helpers, "execute", lambda sql, params=None: None)
    monkeypatch.setattr(oauth_helpers.requests, "post", fake_post)

    token = getattr(oauth_helpers, function_name)(5)

    assert token == "new-access"
    assert captured["data"]["client_secret"] == client_secret
