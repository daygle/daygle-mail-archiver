"""Shared database access for the API and worker processes.

It only depends on SQLAlchemy and takes its DSN from the caller, so each process
resolves its own configuration.

A single :class:`Database` instance is created per process and exposed through
the thin per-application wrappers (``api/src/utils/db.py`` and
``worker/src/db.py``), so existing ``from ...db import query`` call sites and
their test monkeypatching are unaffected.
"""
from contextlib import contextmanager

from sqlalchemy import create_engine, text


class MaterializedResult:
    """A small wrapper for materialized query results.

    Supports ``.mappings().first()``, ``.mappings().all()``, ``.fetchone()``,
    ``.fetchall()``, iteration and exposes ``.rowcount`` for callers that check
    it after DML statements. All rows are read before the connection closes.
    """

    def __init__(self, rows, rowcount=None):
        self._rows = rows
        self.rowcount = rowcount

    def mappings(self):
        return self

    def all(self):
        return self._rows

    def first(self):
        return self._rows[0] if self._rows else None

    def fetchone(self):
        return self.first()

    def fetchall(self):
        return self._rows

    def __iter__(self):
        return iter(self._rows)


class Database:
    """SQLAlchemy-backed query facade for one application process.

    Args:
        dsn: The resolved database DSN (e.g. ``DB_DSN`` from the process
            configuration). The engine is created lazily by SQLAlchemy, so no
            connection is opened until the first statement runs.
    """

    def __init__(self, dsn: str):
        # pool_pre_ping drops dead pooled connections (e.g. after a database
        # restart) instead of letting the next request fail with a stale socket.
        self.engine = create_engine(dsn, future=True, pool_pre_ping=True)

    @contextmanager
    def transaction(self):
        """Run a block of statements atomically in a single DB transaction.

        Commits on success, rolls back on any exception. Statements must be
        executed with :func:`sqlalchemy.text` on the yielded connection, e.g.

            with db.transaction() as conn:
                conn.execute(text("INSERT ..."), {...})
                conn.execute(text("DELETE ..."), {...})
        """
        with self.engine.begin() as conn:
            yield conn

    def _run(self, sql: str, params, *, as_mappings: bool) -> MaterializedResult:
        """Execute one statement and read every row before the connection closes.

        ``rowcount`` is the number of fetched rows for statements that return
        rows (including ``RETURNING``), and the driver's value otherwise.
        """
        with self.engine.begin() as conn:
            result = conn.execute(text(sql), params or {})
            if not result.returns_rows:
                return MaterializedResult([], rowcount=result.rowcount)
            rows = (result.mappings() if as_mappings else result).fetchall()
            return MaterializedResult(rows, rowcount=len(rows))

    def query(self, sql: str, params=None) -> MaterializedResult:
        """Execute a statement; any returned rows are mappings (``row["name"]``)."""
        return self._run(sql, params, as_mappings=True)

    def execute(self, sql: str, params=None) -> MaterializedResult:
        """Execute a statement; any returned rows are tuples (``row[0]``)."""
        return self._run(sql, params, as_mappings=False)
