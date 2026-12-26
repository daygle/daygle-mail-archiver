"""A renumbered or replaced IMAP mailbox must not lose, overwrite or delete mail.

The statements run against SQLite, so the real SQL is exercised.
"""

import os
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "worker" / "src"))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())

import mailbox_state  # noqa: E402
import worker  # noqa: E402
from shared import imap  # noqa: E402
from shared.db import Database  # noqa: E402
from shared.signature import compute_signature  # noqa: E402

ACCOUNT = {"id": 1, "name": "acct", "host": "Mail.example.com", "username": "u"}
SCHEMA = (
    """CREATE TABLE fetch_state (account_id INTEGER, folder TEXT, last_uid INTEGER NOT NULL DEFAULT 0,
       last_sync_token TEXT, mailbox_key TEXT, PRIMARY KEY (account_id, folder))""",
    """CREATE TABLE emails (id INTEGER PRIMARY KEY, source TEXT, folder TEXT, uid INTEGER, subject TEXT,
       sender TEXT, recipients TEXT, date TEXT, date_parsed TEXT, message_id TEXT, raw_email BLOB,
       signature TEXT, compressed BOOLEAN, virus_scanned BOOLEAN DEFAULT FALSE, virus_detected BOOLEAN,
       virus_name TEXT, scan_timestamp TEXT, quarantined BOOLEAN, UNIQUE (source, folder, uid))""",
    """CREATE TABLE quarantined_emails (id INTEGER PRIMARY KEY, original_source TEXT, original_folder TEXT,
       original_uid INTEGER, raw_email BLOB, signature TEXT,
       UNIQUE (original_source, original_folder, original_uid))""",
)


class Mailbox:
    """A folder on an IMAP server."""

    def __init__(self, uid_validity, messages, uid_next=None):
        self.uid_validity = uid_validity
        self.messages = messages
        self.uid_next = uid_next or max(messages, default=0) + 1
        self.commands = []

    def select(self, mailbox, readonly=False):
        return "OK", [b"1"]

    def response(self, name):
        value = {"UIDVALIDITY": self.uid_validity, "UIDNEXT": self.uid_next}[name]
        return name, [None if value is None else str(value).encode()]

    def capability(self):
        return "OK", [b"IMAP4REV1 UIDPLUS"]

    def uid(self, command, *args):
        self.commands.append((command, *args))
        if command == "SEARCH":
            return "OK", [" ".join(map(str, self.messages)).encode()]
        if command == "FETCH":
            return "OK", [(b"1 (RFC822)", self.messages[int(args[0])]), b")"]
        return "OK", [None]

    @property
    def fetched(self):
        return [int(command[1]) for command in self.commands if command[0] == "FETCH"]


class Scanner:
    def __init__(self, enabled=False):
        self.enabled = enabled
        self.scanned = []

    def requires_scan(self):
        return self.enabled

    def scan(self, raw):
        self.scanned.append(raw)
        return False, None, None, True


def message(name):
    return f"Subject: {name}\r\n\r\nbody of {name}".encode()


@pytest.fixture
def db(monkeypatch):
    database = Database("sqlite://")
    database.engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    for statement in SCHEMA:
        database.execute(statement)
    for name in ("query", "execute", "transaction"):
        monkeypatch.setattr(mailbox_state, name, getattr(database, name))
    monkeypatch.setattr(worker, "query", database.query)
    monkeypatch.setattr(worker, "execute", database.execute)
    database.log = []
    monkeypatch.setattr(worker, "log_error", lambda source, text, *a, **k: database.log.append(text))
    database.scanner = Scanner()
    monkeypatch.setattr(worker, "get_clamav_scanner", lambda: database.scanner)
    return database


def sync(mailbox, **changes):
    assert worker._sync_imap_folder(mailbox, {**ACCOUNT, **changes}, "INBOX") is None
    return mailbox


def archive(db):
    return {row["subject"]: row["uid"] for row in db.query("SELECT subject, uid FROM emails").mappings().all()}


def test_unchanged_mailbox_resumes_after_the_last_message(db):
    sync(Mailbox(7, {1: message("a"), 2: message("b")}))
    assert sync(Mailbox(7, {1: message("a"), 2: message("b"), 3: message("c")})).fetched == [3]
    assert archive(db) == {"a": 1, "b": 2, "c": 3}
    assert db.log == []


@pytest.mark.parametrize(
    "uid_validity,changes",
    [(8, {}), (7, {"host": "new.example.com"}), (7, {"username": "someone-else"})],
    ids=["renumbered", "other server", "other user"],
)
def test_new_numbering_misses_overwrites_and_duplicates_nothing(db, uid_validity, changes):
    sync(Mailbox(7, {1: message("a"), 2: message("b"), 3: message("gone")}))

    # "new" has a UID that was used before, "b" moved, "gone" was deleted
    sync(Mailbox(uid_validity, {1: message("new"), 2: message("b")}), **changes)

    uids = archive(db)
    assert uids["new"] == 1 and uids["b"] == 2
    assert uids["a"] < 0 and uids["gone"] < 0
    assert len(uids) == 4
    assert len(db.log) == 1 and "INBOX" in db.log[0]


def test_identical_messages_are_each_kept(db):
    sync(Mailbox(7, {1: message("a"), 2: message("a")}))
    sync(Mailbox(8, {4: message("a"), 5: message("a"), 6: message("a")}))
    assert sorted(row["uid"] for row in db.query("SELECT uid FROM emails").mappings().all()) == [4, 5, 6]


@pytest.mark.parametrize("uid_next,expected", [(6, []), (3, [1, 2])], ids=["same numbering", "already renumbered"])
def test_first_sync_after_the_update(db, uid_next, expected):
    db.execute("INSERT INTO fetch_state (account_id, folder, last_uid) VALUES (1, 'INBOX', 5)")
    assert sync(Mailbox(7, {1: message("a"), 2: message("b")}, uid_next)).fetched == expected
    state = db.query("SELECT mailbox_key FROM fetch_state").mappings().first()
    assert state["mailbox_key"] == "u@mail.example.com/7"


def test_recreated_account_does_not_overwrite_retained_mail(db):
    sync(Mailbox(7, {1: message("old")}))
    db.execute("DELETE FROM fetch_state")
    sync(Mailbox(7, {1: message("new")}))
    assert archive(db) == {"old": -1, "new": 1}


def test_quarantined_message_stays_only_in_quarantine(db):
    db.execute("INSERT INTO fetch_state VALUES (1, 'INBOX', 5, NULL, 'u@mail.example.com/7')")
    db.execute(
        "INSERT INTO quarantined_emails VALUES (1, 'acct', 'INBOX', 5, 'raw', :signature)",
        {"signature": compute_signature(message("bad"))},
    )
    sync(Mailbox(8, {2: message("bad")}))
    assert archive(db) == {}
    assert db.query("SELECT original_uid FROM quarantined_emails").mappings().first()["original_uid"] == 2


def test_released_uids_do_not_clash_with_imports_or_quarantine(db):
    db.execute("INSERT INTO emails (source, folder, uid, subject) VALUES ('acct', 'INBOX', -3, 'import')")
    db.execute("INSERT INTO emails (source, folder, uid, subject) VALUES ('acct', 'Sent', 1, 'other folder')")
    db.execute("INSERT INTO emails (source, folder, uid, subject) VALUES ('acct', 'INBOX', 1, 'a')")
    db.execute("INSERT INTO quarantined_emails VALUES (1, 'acct', 'INBOX', 2, 'raw', 's')")
    sync(Mailbox(8, {}))
    assert archive(db) == {"import": -3, "other folder": 1, "a": -4}
    assert db.query("SELECT original_uid FROM quarantined_emails").mappings().first()["original_uid"] == -5


def test_only_messages_never_scanned_are_scanned_again(db):
    sync(Mailbox(7, {1: message("unscanned")}))
    db.scanner = Scanner(enabled=True)
    sync(Mailbox(7, {1: message("unscanned"), 2: message("scanned")}))
    db.scanner.scanned.clear()

    sync(Mailbox(8, {1: message("scanned"), 2: message("unscanned")}))

    assert db.scanner.scanned == [message("unscanned")]
    rows = db.query("SELECT subject, uid, virus_scanned FROM emails").mappings().all()
    assert {row["subject"]: (row["uid"], bool(row["virus_scanned"])) for row in rows} == {
        "scanned": (1, True),
        "unscanned": (2, True),
    }


def test_failed_release_changes_nothing(db, monkeypatch):
    sync(Mailbox(7, {1: message("a")}))

    def fail(*_args):
        raise RuntimeError("database error")

    monkeypatch.setattr(mailbox_state, "_save_key", fail)
    with pytest.raises(RuntimeError):
        sync(Mailbox(8, {1: message("new")}))
    assert archive(db) == {"a": 1}
    assert db.query("SELECT last_uid FROM fetch_state").mappings().first()["last_uid"] == 1


def test_server_without_uidvalidity_keeps_working(db):
    sync(Mailbox(None, {1: message("a")}))
    assert sync(Mailbox(None, {1: message("a"), 2: message("b")})).fetched == [2]


@pytest.mark.parametrize("uid_validity,allowed", [(7, True), (8, False), (None, False)])
def test_deletion_needs_the_numbering_the_uids_belong_to(uid_validity, allowed):
    mailbox = Mailbox(uid_validity, {1: message("a")})
    expected_key = "u@mail.example.com/7"
    if allowed:
        imap.delete_messages(mailbox, "INBOX", [1], account=ACCOUNT, expected_key=expected_key)
        assert [command[0] for command in mailbox.commands] == ["STORE", "EXPUNGE"]
    else:
        with pytest.raises(RuntimeError, match="renumbered"):
            imap.delete_messages(mailbox, "INBOX", [1], account=ACCOUNT, expected_key=expected_key)
        assert mailbox.commands == []
