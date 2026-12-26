"""One unreadable message must not make a whole export fail."""

import asyncio
import gzip
import io
import os
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet

API_DIR = Path(__file__).resolve().parent.parent / "api"
sys.path.insert(0, str(API_DIR))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret")

from src.routes import emails  # noqa: E402

GOOD = b"Subject: fine\r\n\r\nhello\r\n"
PACKED = gzip.compress(GOOD)


def _row(email_id, raw):
    return {
        "id": email_id, "source": "acct", "folder": "INBOX", "subject": f"mail\n {email_id}",
        "raw_email": raw, "compressed": True,
    }


BAD_ROWS = [
    _row(2, b"not gzip"),
    _row(3, PACKED[:-12]),
    _row(4, PACKED[:12] + bytes([PACKED[12] ^ 255]) + PACKED[13:]),
    _row(5, None),
]


@pytest.fixture
def export(monkeypatch):
    """Export the given rows; returns (response, body, flash, log entries)."""

    def run(rows, kind):
        logged = []

        def fake_query(sql, params=None):
            found = [{"c": len(rows)}] if "COUNT(*)" in sql else [r for r in rows if r["id"] > params["last_id"]]
            return SimpleNamespace(mappings=lambda: SimpleNamespace(first=lambda: found[0], all=lambda: found))

        monkeypatch.setattr(emails, "query", fake_query)
        monkeypatch.setattr(emails, "log", lambda *args: logged.append(args))
        monkeypatch.setattr(emails, "require_login", lambda request: True)
        monkeypatch.setattr(emails, "request_gettext", lambda request: str)
        monkeypatch.setattr(emails, "PermissionChecker", lambda request: SimpleNamespace(has_permission=lambda p: True))
        request = SimpleNamespace(session={"username": "ann"})
        response = emails.export_emails(request, q=None, account="acct", folder=None, format=kind)

        async def read():
            return b"".join([chunk async for chunk in response.body_iterator])

        body = asyncio.run(read()) if hasattr(response, "body_iterator") else None
        return response, body, request.session.get("flash"), logged

    return run


def test_zip_export_leaves_out_and_lists_unreadable_messages(export):
    _response, body, flash, logged = export([_row(1, PACKED), *BAD_ROWS, _row(6, PACKED)], "zip")

    archive = zipfile.ZipFile(io.BytesIO(body))
    assert archive.namelist() == ["email-1.eml", "email-6.eml", "export-errors.txt"]
    assert archive.read("email-6.eml") == GOOD
    listed = archive.read("export-errors.txt").decode()
    assert [f"Email {i} (acct / INBOX): mail {i} - " in listed for i in (2, 3, 4, 5)] == [True] * 4
    assert flash["type"] == "warning" and "2 email(s) exported; 4 could not be read" in flash["message"]
    assert [entry[0] for entry in logged] == ["info", "error"]


def test_mbox_export_leaves_out_unreadable_messages(export):
    _response, body, flash, _logged = export([_row(1, PACKED), *BAD_ROWS, _row(6, PACKED)], "mbox")
    assert body.count(b"Subject: fine") == 2
    assert body.count(b"From - ") == 2
    assert flash["type"] == "warning"


@pytest.mark.parametrize("kind", ["zip", "mbox"])
def test_export_without_any_readable_message_shows_an_error(export, kind):
    response, _body, flash, _logged = export(BAD_ROWS, kind)
    assert response.status_code == 303
    assert flash["type"] == "error"


@pytest.mark.parametrize("kind", ["zip", "mbox"])
def test_intact_export_reports_nothing(export, kind):
    response, body, flash, logged = export([_row(1, PACKED)], kind)
    assert response.status_code == 200 and GOOD[:13] in (body if kind == "mbox" else zipfile.ZipFile(io.BytesIO(body)).read("email-1.eml"))
    assert flash is None
    assert len(logged) == 1
