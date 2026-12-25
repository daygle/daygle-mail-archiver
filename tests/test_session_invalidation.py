"""Regression tests for session invalidation after password changes and resets."""

import os
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import bcrypt
from cryptography.fernet import Fernet

API_DIR = Path(__file__).resolve().parent.parent / "api"
sys.path.insert(0, str(API_DIR))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret")

from src.routes import login as login_mod  # noqa: E402
from src.routes import profile as profile_mod  # noqa: E402
from src.routes import users as users_mod  # noqa: E402


class FakeResult:
    def __init__(self, rows=None):
        self._rows = rows or []

    def mappings(self):
        return self

    def all(self):
        return self._rows

    def first(self):
        return self._rows[0] if self._rows else None


class RowResult:
    def __init__(self, row):
        self._row = row

    def fetchone(self):
        return self._row


def _request(session=None):
    session = session if session is not None else {}
    return SimpleNamespace(session=session, scope={"session": session})


def test_change_password_bumps_session_version_and_keeps_current_session(monkeypatch):
    old_hash = bcrypt.hashpw(b"Oldpass1", bcrypt.gensalt()).decode("utf-8")
    executed = []

    monkeypatch.setattr(
        profile_mod,
        "query",
        lambda sql, params=None: FakeResult([{"password_hash": old_hash}]),
    )

    def fake_execute(sql, params=None):
        executed.append((sql, params))
        return RowResult((4,))

    monkeypatch.setattr(profile_mod, "execute", fake_execute)
    monkeypatch.setattr(profile_mod, "log", lambda *args, **kwargs: None)

    request = _request({"user_id": 7, "username": "tester", "session_version": 3})
    response = profile_mod.change_password(
        request,
        current_password="Oldpass1",
        new_password="Newpass1",
        confirm_password="Newpass1",
    )

    assert response.status_code == 303
    update_sql, _ = executed[-1]
    assert "session_version = session_version + 1" in update_sql
    assert "RETURNING session_version" in update_sql
    assert request.session["session_version"] == 4


def test_reset_password_bumps_session_version(monkeypatch):
    executed = []
    captured = {}

    monkeypatch.setattr(login_mod, "query", lambda sql, params=None: FakeResult([{"id": 9}]))
    monkeypatch.setattr(
        login_mod,
        "execute",
        lambda sql, params=None: executed.append((sql, params)) or FakeResult(),
    )
    monkeypatch.setattr(login_mod, "log", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        login_mod.templates,
        "TemplateResponse",
        lambda name, context: captured.update(name=name, context=context) or FakeResult(),
    )

    request = _request({"user_id": 9, "username": "tester", "session_version": 0})
    login_mod.reset_password_submit(
        request,
        token="reset-token",
        password="Newpass1",
        confirm_password="Newpass1",
    )

    assert captured["name"] == "login.html"
    update_sql, _ = executed[-1]
    assert "session_version = session_version + 1" in update_sql
    assert "password_reset_token = NULL" in update_sql
    # A token reset revokes every session, including one in the same browser.
    assert request.session["session_version"] == 0


def test_admin_password_reset_bumps_target_session_version(monkeypatch):
    executed = []

    class FakeConnection:
        def execute(self, statement, params=None):
            sql = str(statement)
            executed.append((sql, params))
            if "UPDATE users" in sql:
                return RowResult((6,))
            return None

    @contextmanager
    def fake_transaction():
        yield FakeConnection()

    def fake_query(sql, params=None):
        if "WHERE username = :u AND id != :id" in sql:
            return FakeResult([])
        if "SELECT username, first_name, last_name, email" in sql:
            return FakeResult(
                [
                    {
                        "username": "target",
                        "first_name": None,
                        "last_name": None,
                        "email": None,
                        "email_notifications": True,
                        "enabled": True,
                    }
                ]
            )
        if "SELECT role_id FROM user_roles" in sql:
            return FakeResult([{"role_id": 1}])
        raise AssertionError(f"Unexpected query: {sql}")

    monkeypatch.setattr(users_mod, "query", fake_query)
    monkeypatch.setattr(users_mod, "transaction", fake_transaction)
    monkeypatch.setattr(users_mod, "log", lambda *args, **kwargs: None)
    monkeypatch.setattr(users_mod, "check_privileged_user_target", lambda request, user_id: None)
    monkeypatch.setattr(users_mod, "request_gettext", lambda request: lambda text: text)

    request = _request({"user_id": 1, "username": "admin", "session_version": 0})
    response = users_mod.update_user(
        request,
        user_id=2,
        username="target",
        first_name="",
        last_name="",
        email="",
        role_ids=["1"],
        email_notifications=True,
        enabled=True,
        password="Newpass1",
    )

    assert response.status_code == 303
    update_sql, _ = next((sql, params) for sql, params in executed if "UPDATE users" in sql)
    assert "session_version = session_version + 1" in update_sql
    assert "RETURNING session_version" in update_sql
    # The admin session is not the target, so it keeps its own version.
    assert request.session["session_version"] == 0


def test_login_stores_session_version(monkeypatch):
    password_hash = bcrypt.hashpw(b"Passw0rd", bcrypt.gensalt()).decode("utf-8")
    now = datetime.now(timezone.utc)

    def fake_query(sql, params=None):
        if "FROM users" in sql and "WHERE username = :u" in sql:
            return FakeResult(
                [
                    {
                        "id": 3,
                        "username": "tester",
                        "password_hash": password_hash,
                        "date_format": "%d/%m/%Y",
                        "time_format": "%H:%M",
                        "timezone": "UTC",
                        "theme_preference": "system",
                        "enabled": True,
                        "failed_login_attempts": 0,
                        "locked_until": None,
                        "avatar_color": "#007bff",
                        "language": "en",
                        "session_version": 3,
                    }
                ]
            )
        if "SELECT NOW()" in sql:
            return FakeResult([{"now": now}])
        raise AssertionError(f"Unexpected query: {sql}")

    monkeypatch.setattr(login_mod, "query", fake_query)
    monkeypatch.setattr(login_mod, "execute", lambda sql, params=None: FakeResult())
    monkeypatch.setattr(login_mod, "load_user_permissions", lambda user_id: ["view_dashboard"])
    monkeypatch.setattr(login_mod, "get_client_ip", lambda request: "127.0.0.1")
    monkeypatch.setattr(login_mod, "log", lambda *args, **kwargs: None)

    request = _request({})
    response = login_mod.login_submit(
        request,
        username="tester",
        password="Passw0rd",
        language="en",
    )

    assert response.status_code == 303
    assert request.session["session_version"] == 3
