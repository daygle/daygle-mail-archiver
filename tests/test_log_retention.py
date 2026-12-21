"""Regression tests for automatic log retention purging."""

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKER_SRC = REPO_ROOT / "worker" / "src"
sys.path.insert(0, str(WORKER_SRC))
os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
os.environ.setdefault("IMAP_PASSWORD_KEY", Fernet.generate_key().decode())

import worker  # noqa: E402


class _Result:
    def __init__(self, rows=None):
        self._rows = rows or []

    def mappings(self):
        return self

    def all(self):
        return self._rows


def test_purge_old_logs_deletes_in_batches(monkeypatch):
    now_before = datetime.now(timezone.utc)
    batches = iter([[{"id": 1}, {"id": 2}], [{"id": 3}], []])
    select_queries = []
    deletes = []
    log_calls = []

    def fake_query(sql, params=None):
        select_queries.append((sql, params))
        return _Result(next(batches))

    def fake_execute(sql, params=None):
        deletes.append(params["ids"])

    monkeypatch.setattr(worker, "query", fake_query)
    monkeypatch.setattr(worker, "execute", fake_execute)
    monkeypatch.setattr(worker, "log_error", lambda *args, **kwargs: log_calls.append((args, kwargs)))

    deleted = worker.purge_old_logs({"log_retention_days": "30"})

    now_after = datetime.now(timezone.utc)
    assert deleted == 3
    assert deletes == [[1, 2], [3]]
    assert len(select_queries) == 3
    select_sql, select_params = select_queries[0]
    assert "FROM logs" in select_sql
    assert "timestamp < :cutoff" in select_sql
    assert "ORDER BY timestamp, id" in select_sql
    assert select_params["batch"] == worker.PURGE_BATCH_SIZE
    expected_low = now_before - timedelta(days=30)
    expected_high = now_after - timedelta(days=30)
    assert expected_low <= select_params["cutoff"] <= expected_high
    assert log_calls
    assert log_calls[0][1]["level"] == "info"
    assert "Purged 3 logs" in log_calls[0][0][1]


def test_purge_old_logs_disabled_with_zero(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database must not be touched when disabled")

    monkeypatch.setattr(worker, "query", fail)
    monkeypatch.setattr(worker, "execute", fail)
    assert worker.purge_old_logs({"log_retention_days": "0"}) == 0


@pytest.mark.parametrize("value", ["abc", "", "-1", "36501"])
def test_purge_old_logs_rejects_invalid_values(monkeypatch, value):
    log_calls = []

    def fail(*args, **kwargs):
        raise AssertionError("database must not be touched for invalid settings")

    monkeypatch.setattr(worker, "query", fail)
    monkeypatch.setattr(worker, "execute", fail)
    monkeypatch.setattr(worker, "log_error", lambda *args, **kwargs: log_calls.append((args, kwargs)))

    assert worker.purge_old_logs({"log_retention_days": value}) == 0
    assert log_calls
    assert "Invalid log_retention_days setting" in log_calls[0][0][1]


def test_purge_old_logs_disabled_by_default(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database must not be touched when disabled by default")

    monkeypatch.setattr(worker, "query", fail)
    monkeypatch.setattr(worker, "execute", fail)
    assert worker.purge_old_logs({}) == 0


def test_purge_old_logs_caps_batches_per_cycle(monkeypatch):
    batches = 0
    deletes = []

    def fake_query(sql, params=None):
        nonlocal batches
        batches += 1
        return _Result([{"id": batches}])

    def fake_execute(sql, params=None):
        deletes.append(params["ids"])

    monkeypatch.setattr(worker, "query", fake_query)
    monkeypatch.setattr(worker, "execute", fake_execute)
    monkeypatch.setattr(worker, "log_error", lambda *args, **kwargs: None)

    assert worker.purge_old_logs({"log_retention_days": "30"}) == worker.LOG_PURGE_MAX_BATCHES
    assert batches == worker.LOG_PURGE_MAX_BATCHES
    assert len(deletes) == worker.LOG_PURGE_MAX_BATCHES


def test_main_loop_runs_retention_without_fetch_accounts(monkeypatch):
    events = []

    class _StopLoop(Exception):
        pass

    monkeypatch.setattr(worker, "_ensure_worker_schema", lambda: None)
    monkeypatch.setattr(worker, "get_accounts", lambda: [])
    monkeypatch.setattr(worker, "run_retention", lambda: events.append("retention"))
    monkeypatch.setattr(worker.time, "sleep", lambda seconds: (_ for _ in ()).throw(_StopLoop()))

    with pytest.raises(_StopLoop):
        worker.main_loop()

    assert events == ["retention"]


def test_run_retention_purges_logs_when_email_purge_is_disabled(monkeypatch):
    events = []
    settings = {"enable_purge": "false", "log_retention_days": "30"}
    original_purge_emails = worker.purge_old_emails

    monkeypatch.setattr(worker, "get_settings", lambda: settings)
    monkeypatch.setattr(
        worker,
        "purge_old_logs",
        lambda passed_settings=None: events.append(("logs", passed_settings)),
    )
    monkeypatch.setattr(
        worker,
        "purge_old_emails",
        lambda passed_settings=None: (
            events.append(("emails", passed_settings)),
            original_purge_emails(passed_settings),
        ),
    )
    monkeypatch.setattr(worker, "query", lambda *a, **k: _Result([]))
    monkeypatch.setattr(worker, "log_error", lambda *a, **k: None)

    worker.run_retention()

    assert events == [("logs", settings), ("emails", settings)]


def test_run_retention_isolates_log_purge_failure(monkeypatch):
    events = []
    log_calls = []

    def fail_logs(settings=None):
        raise RuntimeError("log delete failed")

    monkeypatch.setattr(worker, "get_settings", lambda: {"enable_purge": "false"})
    monkeypatch.setattr(worker, "purge_old_logs", fail_logs)
    monkeypatch.setattr(worker, "purge_old_emails", lambda settings=None: events.append("emails"))
    monkeypatch.setattr(worker, "log_error", lambda *args, **kwargs: log_calls.append(args))

    worker.run_retention()

    assert events == ["emails"]
    assert log_calls
    assert "Failed to purge old logs" in log_calls[0][1]
