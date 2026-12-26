"""Tests for the worker's alert emails: immediate first alert, summarised repeats."""

import os
import sys
import threading
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

WORKER_SRC = Path(__file__).resolve().parent.parent / "worker" / "src"
sys.path.insert(0, str(WORKER_SRC))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())

import alert_mailer  # noqa: E402


@pytest.fixture
def sent(monkeypatch):
    calls = []
    monkeypatch.setattr(alert_mailer.alert_email, "deliver", lambda *args, **kwargs: calls.append(args))
    return calls


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(alert_mailer.time, "monotonic", lambda: now[0])
    return now


def test_first_alert_is_sent_at_once_and_repeats_are_summarised(sent, clock):
    mailer = alert_mailer.AlertMailer()
    mailer.enqueue(1, "error", "Virus", "found A")
    mailer.send_due()
    assert sent == [([1], "error", "Virus", "found A")]

    for alert_id, message in ((2, "found A"), (3, "found B"), (4, "found A")):
        mailer.enqueue(alert_id, "error", "Virus", message)
    mailer.send_due()
    assert len(sent) == 1

    clock[0] += alert_mailer.SUMMARY_INTERVAL_SECONDS
    mailer.send_due()
    assert sent[1:] == [([2, 3, 4], "error", "Virus (3 alerts)", "- found A (2 times)\n- found B")]
    mailer.send_due()
    assert len(sent) == 2


def test_a_different_alert_is_not_held_back(sent, clock):
    mailer = alert_mailer.AlertMailer()
    mailer.enqueue(1, "error", "Virus", "m")
    mailer.send_due()
    mailer.enqueue(2, "warning", "ClamAV Service Unavailable", "m")
    mailer.send_due()
    assert [call[2] for call in sent] == ["Virus", "ClamAV Service Unavailable"]


def test_long_summaries_are_shortened():
    alerts = [(i, "error", f"virus {i}") for i in range(alert_mailer.MAX_SUMMARY_LINES + 5)]
    title, message = alert_mailer._summarise("Virus", alerts)
    assert title == "Virus (25 alerts)"
    assert message.count("\n") == alert_mailer.MAX_SUMMARY_LINES
    assert message.endswith("- and 5 more")


def test_thread_keeps_running_after_an_unexpected_error(monkeypatch):
    delivered = threading.Event()
    logged = []

    def deliver(alert_ids, *args, **kwargs):
        if alert_ids == [1]:
            raise RuntimeError("boom")
        delivered.set()

    monkeypatch.setattr(alert_mailer.alert_email, "deliver", deliver)
    mailer = alert_mailer.AlertMailer()
    mailer.start(lambda *entry: logged.append(entry))
    mailer.enqueue(1, "error", "A", "m")
    mailer.enqueue(2, "error", "B", "m")

    assert delivered.wait(5)
    assert len(logged) == 1
