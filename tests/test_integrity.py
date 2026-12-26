"""The list pages check a stored message once per change to its row."""
import gzip
import os
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

os.environ.setdefault("DB_DSN", "sqlite://")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret-test-secret-test-secret")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))

import src.routes.quarantine as quarantine_mod  # noqa: E402
from src.utils import integrity  # noqa: E402
from src.utils.email_parser import compute_signature, decompress  # noqa: E402

RAW = b"Subject: hello\r\n\r\nbody"


class _Result(list):
    def mappings(self):
        return self

    def first(self):
        return self[0] if self else None


@pytest.fixture
def stored(monkeypatch):
    """The stored messages by id; ``stored.reads`` lists the ids that were read."""
    class Store(dict):
        reads = []

    store = Store()
    store.reads = []

    def query(sql, params):
        store.reads.append(params["id"])
        row = store.get(params["id"])
        if isinstance(row, Exception):
            raise row
        return _Result([row] if row else [])

    monkeypatch.setattr(integrity, "query", query)
    return store


def _message(raw=RAW, signed=RAW, compressed=True):
    return {
        "signature": compute_signature(signed),
        "raw_email": gzip.compress(raw) if compressed else raw,
        "compressed": compressed,
    }


def _row(version, row_id=1, signature="set"):
    return {"id": row_id, "signature": signature, "row_version": version}


@pytest.fixture
def checker():
    return integrity.IntegrityChecker("emails", "archived", decompress)


def test_unchanged_rows_are_read_once(stored, checker):
    stored[1] = _message()
    assert [checker.check(_row("700"))[0] for _ in range(3)] == ["ok"] * 3
    assert stored.reads == [1]


def test_a_changed_row_is_checked_again(stored, checker):
    stored[1] = _message()
    assert checker.check(_row("700"))[0] == "ok"
    stored[1] = _message(raw=b"tampered")
    assert checker.check(_row("701"))[0] == "modified"


def test_messages_without_signature_are_not_read(stored, checker):
    status, reason = checker.check(_row("700", signature=None))
    assert (status, reason) == ("no_signature", "No signature was stored when this email was archived")
    assert stored.reads == []


def test_failures_are_not_kept(stored, checker):
    stored[1] = RuntimeError("database is down")
    assert checker.check(_row("700")) == ("unknown", "The stored email could not be read")
    stored[1] = {**_message(), "raw_email": b"not gzip"}
    assert checker.check(_row("700"))[0] == "unknown"
    stored[1] = _message()
    assert checker.check(_row("700"))[0] == "ok"


def test_missing_message(stored, checker):
    stored[1] = {**_message(), "raw_email": None}
    assert checker.check(_row("700"))[0] == "no_raw"
    assert checker.check(_row("700", row_id=2))[0] == "no_raw"


def test_quarantined_messages(stored, monkeypatch):
    key, other_key = Fernet(Fernet.generate_key()), Fernet(Fernet.generate_key())
    monkeypatch.setattr(quarantine_mod, "_get_quarantine_fernet", lambda: key)
    plain = _message()
    stored[1] = plain
    stored[2] = {**plain, "raw_email": key.encrypt(plain["raw_email"])}
    stored[3] = {**plain, "raw_email": other_key.encrypt(plain["raw_email"])}
    stored[4] = {**plain, "raw_email": b"damaged"}
    stored[5] = {**plain, "raw_email": memoryview(plain["raw_email"])}
    checker = integrity.IntegrityChecker("quarantined_emails", "quarantined", quarantine_mod._read_stored)

    assert [checker.check(_row("700", row_id=i))[0] for i in range(1, 6)] == [
        "ok", "ok", "encrypted", "modified", "ok",
    ]
