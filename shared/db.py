"""Shared database access for the API and worker processes.

The API and worker historically each carried a private copy of this module.
This is the canonical implementation: it only depends on SQLAlchemy and takes
its DSN from the caller, so each process can resolve configuration (environment
variables, the .conf file, .env-dev) exactly as it did before.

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

    def __init__(self, rows, rowcount=None, returns_rows=False):
        self._rows = rows
        self.rowcount = rowcount
        self._returns_rows = returns_rows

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

    def query(self, sql: str, params=None):
        """Execute a query and fully materialize results before closing the connection.

        If the statement returns rows (including ``RETURNING`` clauses),
        materialize them as mappings. Otherwise return an empty materialized
        result. ``rowcount`` is preserved for callers that inspect it; for
        statements that return rows it is derived from the fetched row count.
        """
        with self.engine.begin() as conn:
            result = conn.execute(text(sql), params or {})
            returns_rows = bool(getattr(result, "returns_rows", False))
            if returns_rows:
                rows = result.mappings().all()
                rowcount = len(rows)
            else:
                rows = []
                rowcount = result.rowcount

        return MaterializedResult(rows, rowcount=rowcount, returns_rows=returns_rows)

    def execute(self, sql: str, params=None):
        """Execute a SQL statement and materialize any returned rows.

        ``RETURNING`` results are read inside the transaction so callers can
        use ``.fetchone()`` / ``.fetchall()`` after the connection is closed.
        """
        with self.engine.begin() as conn:
            result = conn.execute(text(sql), params or {})
            returns_rows = bool(getattr(result, "returns_rows", False))
            if returns_rows:
                rows = result.fetchall()
                rowcount = len(rows)
            else:
                rows = []
                rowcount = result.rowcount

        return MaterializedResult(rows, rowcount=rowcount, returns_rows=returns_rows)
