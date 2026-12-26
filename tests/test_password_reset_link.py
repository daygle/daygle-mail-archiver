"""Password-reset links must never be built from the request's Host header."""

import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet

API_DIR = Path(__file__).resolve().parent.parent / "api"
sys.path.insert(0, str(API_DIR))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())
os.environ.setdefault("SESSION_SECRET", "test-secret")

from src.routes import login  # noqa: E402

USER = {"id": 1, "username": "ann", "email": "ann@example.com"}


@pytest.fixture
def forgot(monkeypatch):
    """Submit the form with a forged Host; returns (page context, sent emails, writes, log)."""

    def submit(public_base_url, email=USER["email"]):
        sent, writes, logged = [], [], []
        found = SimpleNamespace(mappings=lambda: SimpleNamespace(first=lambda: USER if email == USER["email"] else None))
        monkeypatch.setattr(login, "query", lambda *a, **k: found)
        monkeypatch.setattr(login, "execute", lambda *a, **k: writes.append(a))
        monkeypatch.setattr(login, "log", lambda *a, **k: logged.append(a))
        monkeypatch.setattr(login, "send_email", lambda to, subject, body: sent.append((to, body)))
        monkeypatch.setattr(login, "set_language", lambda *a: None)
        monkeypatch.setattr(login, "get_config", lambda key, default=None: public_base_url)
        monkeypatch.setattr(login.templates, "TemplateResponse", lambda name, context: context)
        request = SimpleNamespace(session={}, base_url="https://evil.example/")
        return login.forgot_password_submit(request, email=email, language="en"), sent, writes, logged

    return submit


def test_link_uses_the_configured_address(forgot):
    page, sent, writes, _ = forgot(" https://archive.example.com/ ")
    assert "success" in page
    assert len(writes) == 1
    assert sent[0][0] == USER["email"]
    assert "\nhttps://archive.example.com/reset-password?token=" in sent[0][1]
    assert "evil.example" not in sent[0][1]


@pytest.mark.parametrize("unset", [None, "", "  ", "/"])
def test_nothing_is_sent_without_a_configured_address(forgot, unset):
    page, sent, writes, logged = forgot(unset)
    assert sent == [] and writes == []
    assert "not set up" in page["error"]
    assert "public_base_url" in logged[0][2]


def test_answer_does_not_reveal_whether_the_account_exists(forgot):
    for public_base_url in (None, "https://archive.example.com"):
        answers = [forgot(public_base_url, email)[0] for email in (USER["email"], "nobody@example.com")]
        for answer in answers:
            answer.pop("request")
        assert answers[0] == answers[1]
