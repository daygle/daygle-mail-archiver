"""Database helpers for the worker process.

The canonical implementation lives in ``shared/db.py``; this module binds it to
the worker's configured DSN.
"""
from config import require_config  # also puts the shared package on sys.path
from shared.db import Database

_db = Database(require_config("DB_DSN"))

engine = _db.engine
query = _db.query
execute = _db.execute
transaction = _db.transaction
