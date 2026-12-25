"""Tests for login redirects, privilege guards and the session secret."""

import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException
from sqlalchemy.exc import OperationalError

API_DIR = Path(__file__).resolve().parent.parent / "api"
sys.path.insert(0, str(API_DIR))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret")

from src import app as app_mod  # noqa: E402
from src.routes import login as login_mod  # noqa: E402
from src.utils import permissions, security_middleware  # noqa: E402


def _rows(*rows):
    result = SimpleNamespace(all=lambda: list(rows), first=lambda: rows[0] if rows else None)
    return SimpleNamespace(mappings=lambda: result)


def _request(path="/users", **session):
    return SimpleNamespace(session=session, url=SimpleNamespace(path=path))


@pytest.mark.parametrize("path, status", [("/users", 303), ("/api/users/1", 401)])
def test_anonymous_visitors_are_sent_to_login(path, status):
    dependency = permissions.require_permission("view_users").dependency
    with pytest.raises(HTTPException) as error:
        dependency(_request(path))
    assert error.value.status_code == status
    if status == 303:
        assert error.value.headers == {"Location": "/login"}


def _guard(monkeypatch, held):
    monkeypatch.setattr(permissions.PermissionChecker, "_load_user_permissions", lambda self: held)
    monkeypatch.setattr(permissions, "query", lambda *a, **k: _rows({"role_id": 1}))
    monkeypatch.setattr(
        permissions, "_load_privileged_permissions_for_roles", lambda ids: {"manage_users", "manage_global_settings"}
    )
    return permissions.check_privileged_user_target(_request(user_id=2), 1)


def test_user_manager_cannot_modify_an_administrator(monkeypatch):
    assert "manage_global_settings" in _guard(monkeypatch, ["manage_users"])


def test_administrator_can_modify_an_administrator(monkeypatch):
    assert _guard(monkeypatch, ["manage_users", "manage_global_settings"]) is None


def test_privilege_check_fails_closed(monkeypatch):
    def unavailable(*args, **kwargs):
        raise RuntimeError("db down")

    monkeypatch.setattr(permissions.PermissionChecker, "_load_user_permissions", lambda self: ["manage_users"])
    monkeypatch.setattr(permissions, "query", unavailable)
    assert permissions.check_privileged_user_target(_request(user_id=2), 1)


def test_disabled_user_loses_their_session(monkeypatch):
    def query(sql, params=None):
        # Stands in for a disabled user: the row disappears once enabled is required.
        return _rows() if "AND enabled" in sql else _rows({"session_version": 0})

    monkeypatch.setattr(security_middleware, "query", query)
    assert security_middleware.session_is_current(1, 0) is False


@pytest.mark.parametrize("value", [None, "", "change-me", "CHANGE_ME_GENERATE_A_UNIQUE_SECRET"])
def test_known_session_secrets_are_replaced(monkeypatch, value):
    monkeypatch.setattr(app_mod, "get_config", lambda key, default=None: value)
    first, second = app_mod._load_session_secret(), app_mod._load_session_secret()
    assert first != second and first != value and len(first) >= 32


def test_database_outage_does_not_open_the_setup_wizard(monkeypatch):
    def unavailable(*args, **kwargs):
        raise OperationalError("SELECT", {}, Exception("db down"))

    monkeypatch.setattr(login_mod, "query", unavailable)
    with pytest.raises(OperationalError):
        login_mod.is_setup_complete()


def test_reset_tokens_are_stored_hashed():
    assert "secret-token" not in login_mod._hash_reset_token("secret-token")
