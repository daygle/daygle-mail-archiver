"""Regression tests for worker error propagation and secret decryption."""

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests
from cryptography.fernet import Fernet

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKER_SRC = REPO_ROOT / "worker" / "src"
sys.path.insert(0, str(WORKER_SRC))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())

import worker  # noqa: E402
from mailbox_state import SyncPosition  # noqa: E402
from security import encrypt_password  # noqa: E402


@pytest.fixture(autouse=True)
def _no_released_messages(monkeypatch):
    """The fake databases below hold no message waiting for a new UID."""
    monkeypatch.setattr(worker, "adopt_archived_copy", lambda *a: None)


class _Row:
    def __init__(self, data):
        self._data = data

    def mappings(self):
        return self

    def first(self):
        return dict(self._data)


class _FakeHTTPResponse:
    status_code = 200
    text = ""

    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


def test_process_imap_account_raises_on_decrypt_failure(monkeypatch):
    monkeypatch.setattr(worker, "log_error", lambda *a, **k: None)
    account = {
        "id": 1,
        "name": "acct",
        "account_type": "imap",
        "password_encrypted": "not-a-valid-fernet-token",
    }

    with pytest.raises(RuntimeError, match="Failed to decrypt password"):
        worker.process_imap_account(account)


def test_process_account_records_error_instead_of_success(monkeypatch):
    events = []

    def failing_process(account):
        raise RuntimeError("bad password")

    monkeypatch.setattr(worker, "update_heartbeat", lambda account_id: events.append(("heartbeat", account_id)))
    monkeypatch.setattr(worker, "process_imap_account", failing_process)
    monkeypatch.setattr(worker, "log_error", lambda *a, **k: events.append(("log", a)))
    monkeypatch.setattr(worker, "update_success", lambda account_id: events.append(("success", account_id)))
    monkeypatch.setattr(worker, "update_error", lambda account_id, msg: events.append(("error", account_id, msg)))

    worker.process_account({"id": 1, "name": "acct", "account_type": "imap"})

    assert ("success", 1) not in events
    error_events = [e for e in events if e[0] == "error"]
    assert error_events and "bad password" in error_events[0][2]


def test_process_gmail_account_keeps_sync_token_on_message_failure(monkeypatch):
    class _FailingGmailClient:
        def __init__(self, token, last_success):
            pass

        def fetch_new_emails(self, last_sync_token):
            return ["msg-1"]

        def get_message_raw(self, email_id):
            raise RuntimeError("network failed")

    advanced = []
    monkeypatch.setattr(worker, "GmailClient", _FailingGmailClient)
    monkeypatch.setattr(worker, "get_valid_token", lambda account_id, account_type: "token")
    monkeypatch.setattr(worker, "get_last_sync_token", lambda account_id, folder: None)
    monkeypatch.setattr(worker, "set_last_sync_token", lambda account_id, folder, token: advanced.append(token))
    monkeypatch.setattr(worker, "log_error", lambda *a, **k: None)

    with pytest.raises(RuntimeError, match="sync token not advanced"):
        worker.process_gmail_account({"id": 1, "name": "acct"})

    assert advanced == []


def test_process_o365_account_keeps_delta_link_on_message_failure(monkeypatch):
    class _FailingO365Client:
        def __init__(self, token):
            pass

        def fetch_new_emails(self, last_delta_link):
            return ["msg-1"]

        def get_message_mime(self, email_id):
            raise RuntimeError("graph failed")

    advanced = []
    monkeypatch.setattr(worker, "O365Client", _FailingO365Client)
    monkeypatch.setattr(worker, "get_valid_token", lambda account_id, account_type: "token")
    monkeypatch.setattr(worker, "get_last_sync_token", lambda account_id, folder: None)
    monkeypatch.setattr(worker, "set_last_sync_token", lambda account_id, folder, token: advanced.append(token))
    monkeypatch.setattr(worker, "log_error", lambda *a, **k: None)

    with pytest.raises(RuntimeError, match="delta link not advanced"):
        worker.process_o365_account({"id": 1, "name": "acct"})

    assert advanced == []


class _FailedScanScanner:
    def requires_scan(self):
        return True

    def exceeds_scan_limit(self, raw):
        return False

    def scan(self, raw):
        return False, None, None, False


def test_store_email_raises_when_clamav_scan_does_not_complete(monkeypatch):
    monkeypatch.setattr(worker, "get_clamav_scanner", lambda: _FailedScanScanner())
    monkeypatch.setattr(worker, "log_error", lambda *a, **k: None)

    with pytest.raises(RuntimeError, match="ClamAV scan did not complete"):
        worker.store_email("acct", "INBOX", 1, b"Subject: test\r\n\r\nbody")


class _NoScanScanner:
    def requires_scan(self):
        return False


def test_store_email_normalizes_out_of_range_date_offset(monkeypatch):
    captured = {}

    def fake_execute(sql, params=None):
        captured["sql"] = sql
        captured["params"] = params

    monkeypatch.setattr(worker, "get_clamav_scanner", lambda: _NoScanScanner())
    monkeypatch.setattr(worker, "execute", fake_execute)

    raw = (
        b"From: sender@example.com\r\n"
        b"To: recv@example.com\r\n"
        b"Subject: bad offset\r\n"
        b"Date: Sun, 22 Nov 2026 18:53:26 +1600\r\n"
        b"\r\n"
        b"body\r\n"
    )
    assert worker.store_email("acct", "INBOX", 1, raw) is True
    assert captured["params"]["date"] == "Sun, 22 Nov 2026 18:53:26 +1600"
    assert captured["params"]["date_parsed"] == datetime(2026, 11, 22, 2, 53, 26, tzinfo=timezone.utc)
    assert captured["params"]["date_parsed"].utcoffset() == timedelta(0)


class _QuarantineScanner:
    _quarantine_in_db = True
    _quarantine_encrypt = False
    _quarantine_key = None
    _quarantine_retention_days = 90

    def requires_scan(self):
        return True

    def scan(self, raw):
        return True, "Eicar-Test", datetime.now(timezone.utc), True

    def get_action(self):
        return "quarantine"


def test_store_email_raises_when_quarantine_insert_fails(monkeypatch):
    monkeypatch.setattr(worker, "get_clamav_scanner", lambda: _QuarantineScanner())
    monkeypatch.setattr(worker, "log_error", lambda *a, **k: None)
    monkeypatch.setattr(worker, "create_alert", lambda *a, **k: None)

    def failing_execute(sql, params=None):
        if "INSERT INTO quarantined_emails" in sql:
            raise RuntimeError("quarantine database failed")

    monkeypatch.setattr(worker, "execute", failing_execute)

    with pytest.raises(RuntimeError, match="quarantine database failed"):
        worker.store_email("acct", "INBOX", 1, b"Subject: test\r\n\r\nbody")


@pytest.mark.parametrize("legacy_plaintext", [False, True])
def test_worker_refresh_sends_decrypted_oauth_client_secret(monkeypatch, legacy_plaintext):
    client_secret = "client-secret-value"
    stored_secret = client_secret if legacy_plaintext else encrypt_password(client_secret)
    row = {
        "oauth_access_token": encrypt_password("expired-access-token"),
        "oauth_refresh_token": encrypt_password("refresh-token"),
        "oauth_token_expiry": datetime.now(timezone.utc) - timedelta(minutes=1),
        "oauth_client_id": "client-id",
        "oauth_client_secret": stored_secret,
    }
    captured = {}

    def fake_post(url, data=None, timeout=None):
        captured["data"] = data
        return _FakeHTTPResponse(
            {"access_token": "new-access-token", "refresh_token": "new-refresh-token", "expires_in": 3600}
        )

    monkeypatch.setattr(worker, "query", lambda sql, params=None: _Row(row))
    monkeypatch.setattr(worker, "execute", lambda sql, params=None: None)
    monkeypatch.setattr(worker, "log_error", lambda *a, **k: None)
    monkeypatch.setattr(requests, "post", fake_post)

    token = worker.get_valid_token(5, "gmail")

    assert token == "new-access-token"
    assert captured["data"]["client_secret"] == client_secret


class _FakeImap:
    def __init__(self, messages, broken=()):
        self.messages = messages
        self.broken = broken

    def select(self, mailbox, readonly=False):
        return "OK", [b""]

    def uid(self, command, *args):
        if command == "SEARCH":
            return "OK", [" ".join(map(str, self.messages)).encode()]
        uid = int(args[0])
        if uid in self.broken:
            return "NO", [None]
        return "OK", [(b"1 (RFC822)", b"raw"), b")"]


def test_unreadable_message_keeps_earlier_progress_and_is_not_skipped(monkeypatch):
    stored, saved = [], []
    monkeypatch.setattr(worker, "sync_position", lambda *a: SyncPosition(0))
    monkeypatch.setattr(worker, "set_last_uid", lambda account_id, folder, uid: saved.append(uid))
    monkeypatch.setattr(worker, "store_email", lambda source, folder, uid, raw: stored.append(uid))

    failure = worker._sync_imap_folder(_FakeImap([3, 1, 2], broken={3}), {"id": 1, "name": "a"}, "INBOX")

    assert stored == [1, 2]
    assert saved == [2]
    assert "UID 3" in failure


@pytest.mark.parametrize("expunge_deleted", [True, False])
def test_pending_expunge_is_retried_without_new_mail(monkeypatch, expunge_deleted):
    expunged = []
    conn = _FakeImap([5])
    conn.expunge = lambda: expunged.append(True)
    monkeypatch.setattr(worker, "sync_position", lambda *a: SyncPosition(5))
    account = {"id": 1, "name": "a", "delete_after_processing": True, "expunge_deleted": expunge_deleted}

    assert worker._sync_imap_folder(conn, account, "INBOX") is None
    assert bool(expunged) is expunge_deleted


def test_oversize_message_is_archived_unscanned(monkeypatch):
    inserted = []

    class Scanner:
        def requires_scan(self):
            return True

        def scan(self, raw):
            return False, None, None, False

        def exceeds_scan_limit(self, raw):
            return True

    monkeypatch.setattr(worker, "get_clamav_scanner", lambda: Scanner())
    monkeypatch.setattr(worker, "log_error", lambda *a, **k: None)
    monkeypatch.setattr(worker, "create_alert", lambda *a, **k: None)
    monkeypatch.setattr(worker, "query", lambda *a, **k: _Row({}))
    monkeypatch.setattr(worker, "execute", lambda sql, params=None: inserted.append(params))

    assert worker.store_email("a", "INBOX", 1, b"Subject: big\r\n\r\nbody") is True
    assert inserted[-1]["virus_scanned"] is False


def test_certificate_errors_are_not_retried():
    assert not worker._is_transient_network_error(worker.ssl.SSLCertVerificationError("self-signed"))
    assert worker._is_transient_network_error(ConnectionResetError())


@pytest.fixture
def sync(monkeypatch):
    """Drive process_account with a controllable outcome, clock and alert log."""
    state = SimpleNamespace(error=None, now=1000.0, alerts=[])

    def process(account):
        if state.error:
            raise state.error

    def run(times=1, account_id=1):
        for _ in range(times):
            worker.process_account({"id": account_id, "name": "acct", "account_type": "imap"})

    for name in ("update_heartbeat", "update_success", "update_error", "log_error"):
        monkeypatch.setattr(worker, name, lambda *a, **k: None)
    monkeypatch.setattr(worker, "process_imap_account", process)
    monkeypatch.setattr(worker, "create_alert", lambda *args: state.alerts.append(args))
    monkeypatch.setattr(worker.time, "monotonic", lambda: state.now)
    monkeypatch.setattr(worker, "_sync_failures", {})
    state.run = run
    return state


def test_account_sync_alert_waits_for_a_second_failure_and_is_not_repeated(sync):
    sync.error = RuntimeError("login refused")
    sync.run()
    assert sync.alerts == []
    sync.run(5)

    assert len(sync.alerts) == 1
    alert_type, _title, message, _details, trigger_key = sync.alerts[0]
    assert (alert_type, trigger_key) == ("error", "account_sync_error")
    assert "acct" in message and "login refused" in message


def test_account_sync_alert_is_repeated_daily_while_the_account_fails(sync):
    sync.error = RuntimeError("down")
    sync.run(3)
    sync.now += worker.SYNC_ALERT_REPEAT_SECONDS
    sync.run(2)
    assert len(sync.alerts) == 2


def test_recovery_resets_the_account_sync_alert(sync):
    for _ in range(2):
        sync.error = RuntimeError("down")
        sync.run()
        sync.error = None
        sync.run()
    assert sync.alerts == []

    sync.error = RuntimeError("down")
    sync.run(2)
    sync.error = None
    sync.run()
    sync.error = RuntimeError("down")
    sync.run(2)
    assert len(sync.alerts) == 2


def test_accounts_are_counted_separately_and_forgotten_when_disabled(sync):
    sync.error = RuntimeError("down")
    sync.run(account_id=1)
    sync.run(account_id=2)
    assert sync.alerts == []

    worker._forget_inactive_accounts([{"id": 2}])
    assert list(worker._sync_failures) == [2]
