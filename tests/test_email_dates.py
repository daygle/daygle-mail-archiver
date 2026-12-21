"""Regression tests for RFC 5322 email date normalization."""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from shared.email_dates import parse_email_date


@pytest.mark.parametrize(
    "date_header, expected",
    [
        # PostgreSQL rejects +16:00; storing the same instant in UTC avoids it.
        ("Sun, 22 Nov 2026 18:53:26 +1600", datetime(2026, 11, 22, 2, 53, 26, tzinfo=timezone.utc)),
        ("Sun, 22 Nov 2026 18:53:26 -1600", datetime(2026, 11, 23, 10, 53, 26, tzinfo=timezone.utc)),
        ("Sun, 22 Nov 2026 18:53:26 +2359", datetime(2026, 11, 21, 18, 54, 26, tzinfo=timezone.utc)),
        ("Sun, 22 Nov 2026 18:53:26 +1400", datetime(2026, 11, 22, 4, 53, 26, tzinfo=timezone.utc)),
        # Naive headers are treated as UTC.
        ("Tue, 02 Jan 2024 12:00:00", datetime(2024, 1, 2, 12, 0, 0, tzinfo=timezone.utc)),
    ],
)
def test_parse_email_date_normalizes_to_utc(date_header, expected):
    parsed = parse_email_date(date_header)
    assert parsed == expected
    assert parsed.utcoffset() == timedelta(0)


@pytest.mark.parametrize("value", [None, "", "not a date", "Tue, 32 Jan 2024 12:00:00 +0000"])
def test_parse_email_date_returns_none_for_invalid_values(value):
    assert parse_email_date(value) is None


def test_worker_imports_without_api_only_dependencies():
    """The worker image has no pytz, so shared/email_dates must stay stdlib-only."""
    repo_root = Path(__file__).resolve().parent.parent
    worker_src = repo_root / "worker" / "src"
    code = (
        "import sys\n"
        "class BlockPytz:\n"
        "    def find_spec(self, fullname, path=None, target=None):\n"
        "        if fullname == 'pytz' or fullname.startswith('pytz.'):\n"
        "            raise ModuleNotFoundError(\"No module named 'pytz'\")\n"
        "sys.meta_path.insert(0, BlockPytz())\n"
        f"sys.path.insert(0, {str(worker_src)!r})\n"
        "import worker\n"
        "assert callable(worker.parse_email_date)\n"
    )
    env = os.environ.copy()
    env.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
    env.setdefault("IMAP_PASSWORD_KEY", "test-key")
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_backfill_date_parsed_normalizes_out_of_range_offset(monkeypatch):
    api_dir = Path(__file__).resolve().parent.parent / "api"
    if str(api_dir) not in sys.path:
        sys.path.insert(0, str(api_dir))
    os.environ.setdefault("DB_DSN", "postgresql+psycopg2://test:test@localhost:5432/test")
    os.environ.setdefault("IMAP_PASSWORD_KEY", "test-key")
    os.environ.setdefault("SESSION_SECRET", "test-secret")

    from src import app as app_module

    class Result:
        def __init__(self, rows):
            self._rows = rows

        def mappings(self):
            return self

        def all(self):
            return self._rows

    def fake_query(sql, params=None):
        if "FROM emails" in sql:
            return Result([{"id": 7, "date": "Sun, 22 Nov 2026 18:53:26 +1600"}])
        return Result([])

    updates = []
    monkeypatch.setattr(app_module, "query", fake_query)
    monkeypatch.setattr(app_module, "execute", lambda sql, params=None: updates.append(params))
    monkeypatch.setattr(app_module, "log", lambda *a, **k: None)

    app_module._backfill_date_parsed()

    assert updates == [{"dp": datetime(2026, 11, 22, 2, 53, 26, tzinfo=timezone.utc), "id": 7}]
