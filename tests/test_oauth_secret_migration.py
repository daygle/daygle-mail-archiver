"""Regression tests for migrating legacy plaintext OAuth client secrets."""

import os
import sys
from pathlib import Path

from cryptography.fernet import Fernet

API_DIR = Path(__file__).resolve().parent.parent / "api"
sys.path.insert(0, str(API_DIR))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret")

import src.app as app  # noqa: E402
from shared.db import Database  # noqa: E402
from src.utils import crypto  # noqa: E402


def _setup_db(tmp_path, monkeypatch):
    db = Database(f"sqlite:///{tmp_path / 'test.db'}")
    db.execute(
        "CREATE TABLE fetch_accounts (id INTEGER PRIMARY KEY, oauth_client_secret TEXT)"
    )
    monkeypatch.setattr(app, "query", db.query)
    monkeypatch.setattr(app, "execute", db.execute)
    logs = []
    monkeypatch.setattr(app, "log", lambda *args: logs.append(args))
    monkeypatch.setattr(app, "_OAUTH_SECRET_MIGRATION_BATCH", 2)
    return db, logs


def test_migration_encrypts_plaintext_rows_and_is_idempotent(tmp_path, monkeypatch):
    db, logs = _setup_db(tmp_path, monkeypatch)
    already_encrypted = crypto.encrypt_password("already-secret")
    other_key_ciphertext = Fernet(Fernet.generate_key()).encrypt(b"other-key-secret").decode()

    rows = [
        (1, "legacy-one"),
        (2, already_encrypted),
        (3, None),
        (4, ""),
        (5, other_key_ciphertext),
        (6, "legacy-two"),
    ]
    for row_id, secret in rows:
        db.execute(
            "INSERT INTO fetch_accounts (id, oauth_client_secret) VALUES (:id, :secret)",
            {"id": row_id, "secret": secret},
        )

    app._migrate_oauth_client_secrets()

    by_id = {
        row["id"]: row["oauth_client_secret"]
        for row in db.query("SELECT id, oauth_client_secret FROM fetch_accounts").mappings().all()
    }
    assert by_id[1] != "legacy-one"
    assert crypto.decrypt_password(by_id[1]) == "legacy-one"
    assert by_id[2] == already_encrypted
    assert by_id[3] is None
    assert by_id[4] == ""
    assert by_id[5] == other_key_ciphertext  # bad-key ciphertext is not double-encrypted
    assert by_id[6] != "legacy-two"
    assert crypto.decrypt_password(by_id[6]) == "legacy-two"
    assert any("Encrypted 2 legacy OAuth client secret row(s)" in entry[2] for entry in logs)

    # A second startup must leave every stored value unchanged.
    app._migrate_oauth_client_secrets()
    after_second_run = {
        row["id"]: row["oauth_client_secret"]
        for row in db.query("SELECT id, oauth_client_secret FROM fetch_accounts").mappings().all()
    }
    assert after_second_run == by_id
    assert len(logs) == 1
