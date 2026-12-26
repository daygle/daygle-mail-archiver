"""Tests for header decoding and message parsing."""

import os
import sys
from email.message import EmailMessage
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

API_DIR = Path(__file__).resolve().parent.parent / "api"
sys.path.insert(0, str(API_DIR))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret")

from src.routes import emails as emails_mod  # noqa: E402
from src.utils.email_parser import attachment_data, get_attachment_parts, parse_email  # noqa: E402
from shared.email_headers import decode_header  # noqa: E402


@pytest.mark.parametrize("raw, expected", [
    (None, ""),
    ("plain", "plain"),
    ("=?utf-8?q?B=C3=B6b?= <b@x>", "Böb <b@x>"),
    ("=?no-such-charset?q?abc?=", "abc"),
    ("=?utf-8?b?!!!?=", None),  # malformed: must not raise
    ("nul\x00byte", "nulbyte"),
])
def test_decode_header_never_raises(raw, expected):
    decoded = decode_header(raw)
    decoded.encode("utf-8")
    assert "\x00" not in decoded
    if expected is not None:
        assert decoded == expected


def test_attachment_list_matches_download_index():
    message = EmailMessage()
    message["Subject"] = "s"
    message.set_content("body")
    message.add_attachment("a text file", filename="notes.txt")
    message.add_attachment(b"\x00\x01", maintype="application", subtype="octet-stream", filename="data.bin")
    raw = message.as_bytes()

    listed = parse_email(raw)["body"]["attachments"]
    parts = get_attachment_parts(raw)

    assert [a["filename"] for a in listed] == ["notes.txt", "data.bin"]
    assert [p.get_filename() for p in parts] == ["notes.txt", "data.bin"]
    assert attachment_data(parts[1]) == b"\x00\x01"


def test_inline_images_are_matched_by_exact_content_id():
    message = EmailMessage()
    message.set_content("text")
    message.add_alternative('<img src="cid:img1"><img src="cid:img10">', subtype="html")
    html_part = message.get_payload()[1]
    for name, data in (("img1", b"one"), ("img10", b"ten")):
        html_part.add_related(data, maintype="image", subtype="png", cid=f"<{name}>")

    body = parse_email(message.as_bytes())["body"]

    images = body["embedded_images"]
    assert body["html"].split('"')[1] == images["img1"]
    assert body["html"].split('"')[3] == images["img10"]
    assert images["img1"] != images["img10"]


def test_mbox_export_escapes_from_lines():
    written = []

    class Spool:
        write = staticmethod(written.append)

    emails_mod._write_mbox_message(Spool, b"Subject: s\n\nFrom here on\n>From there\n")

    lines = b"".join(written).split(b"\n")
    assert lines[0].startswith(b"From - ")
    assert b">From here on" in lines and b">>From there" in lines
