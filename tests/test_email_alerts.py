"""Regression tests for alert email delivery over a shared SMTP connection."""

import os
import sys
from pathlib import Path

from cryptography.fernet import Fernet

API_DIR = Path(__file__).resolve().parent.parent / "api"
sys.path.insert(0, str(API_DIR))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret")

from src.utils import email as email_mod  # noqa: E402


class FakeSMTP:
    def __init__(self):
        self.logins = []
        self.sent = []
        self.fail_recipients = set()

    def login(self, username, password):
        self.logins.append((username, password))

    def sendmail(self, from_addr, to_addrs, message):
        recipient = to_addrs[0] if isinstance(to_addrs, list) else to_addrs
        if recipient in self.fail_recipients:
            raise RuntimeError(f"rejected {recipient}")
        self.sent.append((from_addr, to_addrs, message))


def _config():
    return {
        "enabled": True,
        "host": "smtp.example.test",
        "port": 587,
        "username": "mailer",
        "password": "secret",
        "use_tls": True,
        "from_email": "alerts@example.test",
        "from_name": "Daygle Mail Archiver",
    }


def _patch_smtp(monkeypatch, server):
    opened = []
    closed = []
    monkeypatch.setattr(email_mod, "get_smtp_config", _config)
    monkeypatch.setattr(
        email_mod,
        "_open_smtp_connection",
        lambda config: opened.append(config) or server,
    )
    monkeypatch.setattr(
        email_mod,
        "_close_smtp_connection",
        lambda connection: closed.append(connection),
    )
    monkeypatch.setattr(email_mod, "log", lambda *args, **kwargs: None)
    return opened, closed


def test_send_alert_email_reuses_one_smtp_connection(monkeypatch):
    server = FakeSMTP()
    opened, closed = _patch_smtp(monkeypatch, server)

    ok = email_mod.send_alert_email(
        "error",
        "Disk full",
        "The archive disk is full.",
        ["one@example.test", "two@example.test", "three@example.test"],
    )

    assert ok is True
    assert len(opened) == 1
    assert server.logins == [("mailer", "secret")]
    assert [recipient for _, recipient, _ in server.sent] == [
        ["one@example.test"],
        ["two@example.test"],
        ["three@example.test"],
    ]
    assert closed == [server]


def test_send_alert_email_reports_partial_failure_on_shared_connection(monkeypatch):
    server = FakeSMTP()
    server.fail_recipients = {"bad@example.test"}
    opened, closed = _patch_smtp(monkeypatch, server)

    ok = email_mod.send_alert_email(
        "warning",
        "Disk almost full",
        "The archive disk is almost full.",
        ["good@example.test", "bad@example.test", "other@example.test"],
    )

    assert ok is False
    assert len(opened) == 1
    assert [recipient for _, recipient, _ in server.sent] == [
        ["good@example.test"],
        ["other@example.test"],
    ]
    assert closed == [server]
