"""Integrity check of the stored messages on the list pages."""
from functools import lru_cache
from typing import Callable, Optional

from .db import query
from .email_parser import compute_signature

# Results to keep per table. One takes a few hundred bytes.
_MAX_RESULTS = 20_000


class IntegrityChecker:
    """Compares stored messages with their signatures, once per change to a row.

    The check has to read, decompress and hash the whole message. PostgreSQL
    gives a row a new ``xmin`` on every update, so a result holds for as long as
    the ``row_version`` in the list is the same.
    """

    def __init__(self, table: str, action: str, read_raw: Callable[[bytes, bool], Optional[bytes]]):
        """``read_raw`` turns a stored message into its original bytes, or None when it cannot be decrypted."""
        self._table = table
        self._action = action
        self._read_raw = read_raw
        self._check_stored = lru_cache(maxsize=_MAX_RESULTS)(self._check_stored)

    def check(self, row) -> tuple[str, str]:
        """Status and reason for a listed row with ``id``, ``signature`` and ``row_version``."""
        if row["signature"] is None:
            return "no_signature", f"No signature was stored when this email was {self._action}"
        try:
            return self._check_stored(row["id"], row["row_version"])
        except Exception:  # not kept, so the next page load tries again
            return "unknown", "The stored email could not be read"

    def _check_stored(self, row_id: int, row_version: str) -> tuple[str, str]:
        # One message at a time: a page of large ones would not fit in memory.
        stored = query(
            f"SELECT signature, raw_email, compressed FROM {self._table} WHERE id = :id",
            {"id": row_id},
        ).mappings().first()
        if not stored or stored["raw_email"] is None:
            return "no_raw", "No raw email data available"
        raw = self._read_raw(stored["raw_email"], bool(stored["compressed"]))
        if raw is None:
            return "encrypted", "Could not decrypt file to verify integrity"
        if compute_signature(raw) == stored["signature"]:
            return "ok", "The current hash matches the original signature"
        return "modified", "Stored hash does not match current hash"
