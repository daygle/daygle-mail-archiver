"""Integrity signature for raw emails, shared by the API and worker.

The worker stores this value when it archives a message and the API recomputes
it to detect changes, so both must use the same implementation.
"""
import hashlib


def compute_signature(raw: bytes) -> str:
    """Return the SHA-256 hex digest of the raw email bytes ("" for None)."""
    return "" if raw is None else hashlib.sha256(raw).hexdigest()
