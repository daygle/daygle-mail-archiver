"""Regression tests for alert email delivery over a shared SMTP connection."""

import os
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

API_DIR = Path(__file__).resolve().parent.parent / "api"
sys.path.insert(0, str(API_DIR))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret")

from src.utils import alerts as alerts_mod  # noqa: E402
from shared import alert_email, smtp  # noqa: E402


class FakeSMTP:
    def __init__(self):
        self.sent = []
        self.fail_recipients = set()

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
    monkeypatch.setattr(alert_email.smtp, "open_connection", lambda config: opened.append(config) or server)
    monkeypatch.setattr(alert_email.smtp, "close_connection", closed.append)
    return opened, closed


def _no_log(*args):
    pass


def test_send_alert_email_reuses_one_smtp_connection(monkeypatch):
    server = FakeSMTP()
    opened, closed = _patch_smtp(monkeypatch, server)

    ok = alert_email.send(
        _config(),
        "error",
        "Disk full",
        "The archive disk is full.",
        ["one@example.test", "two@example.test", "three@example.test"],
        _no_log,
    )

    assert ok is True
    assert len(opened) == 1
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

    ok = alert_email.send(
        _config(),
        "warning",
        "Disk almost full",
        "The archive disk is almost full.",
        ["good@example.test", "bad@example.test", "other@example.test"],
        _no_log,
    )

    assert ok is False
    assert len(opened) == 1
    assert [recipient for _, recipient, _ in server.sent] == [
        ["good@example.test"],
        ["other@example.test"],
    ]
    assert closed == [server]


class _Result:
    def __init__(self, rows):
        self._rows = rows

    def mappings(self):
        return self

    def all(self):
        return self._rows


def _database(enabled="true", recipients=("admin@example.test",)):
    settings = {"smtp_enabled": enabled, "smtp_host": "h", "smtp_from_email": "f@x", "smtp_password": "legacy"}

    def query(sql, params=None):
        if "FROM settings" in sql:
            return _Result([{"key": k, "value": v} for k, v in settings.items()])
        return _Result([{"email": address} for address in recipients])

    return query


def _refuse(value):
    raise ValueError("not encrypted")


def _deliver(query, log=_no_log):
    executed = []
    alert_email.deliver(
        [4, 5], "error", "T", "m", query=query, execute=lambda sql, params: executed.append(params),
        decrypt=_refuse, log=log,
    )
    return executed


def test_deliver_marks_the_alerts_as_sent(monkeypatch):
    server = FakeSMTP()
    opened, _ = _patch_smtp(monkeypatch, server)

    assert _deliver(_database()) == [{"ids": [4, 5]}]
    assert [to for _, to, _ in server.sent] == [["admin@example.test"]]
    assert opened[0]["password"] == "legacy"


def test_failed_delivery_is_logged_and_not_marked_as_sent(monkeypatch):
    server = FakeSMTP()
    server.fail_recipients = {"admin@example.test"}
    _patch_smtp(monkeypatch, server)
    logged = []

    assert _deliver(_database(), log=lambda *entry: logged.append(entry)) == []
    assert ("error", "Alert", "Failed to send email for 2 alerts", "") in logged


def test_nothing_is_sent_or_logged_while_smtp_is_disabled(monkeypatch):
    opened, _ = _patch_smtp(monkeypatch, FakeSMTP())
    logged = []

    assert _deliver(_database(enabled="false"), log=lambda *entry: logged.append(entry) if entry[0] != "debug" else None) == []
    assert opened == [] and logged == []


def test_api_alert_is_delivered_through_the_shared_code(monkeypatch):
    calls = []
    monkeypatch.setattr(alerts_mod.alert_email, "deliver", lambda *args, **kwargs: calls.append(args))
    alerts_mod._send_alert_email(7, "error", "T", "m")
    assert calls == [([7], "error", "T", "m")]


@pytest.mark.parametrize("use_tls", [True, False])
def test_connection_is_encrypted_before_login_and_closed_on_failure(monkeypatch, use_tls):
    steps = []

    class Server:
        def __init__(self, host, port, timeout, context=None):
            steps.append("tls" if context else "plain")

        def starttls(self, context):
            steps.append("tls")

        def login(self, username, password):
            steps.append("login")
            raise RuntimeError("bad credentials")

        def quit(self):
            steps.append("quit")

    monkeypatch.setattr(smtp.smtplib, "SMTP", Server)
    monkeypatch.setattr(smtp.smtplib, "SMTP_SSL", Server)

    with pytest.raises(RuntimeError):
        smtp.open_connection({**_config(), "use_tls": use_tls})
    assert steps[-3:] == ["tls", "login", "quit"]
