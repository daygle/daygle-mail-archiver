"""Stdlib-only RFC 5322 email date parsing shared by API and worker."""

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime


def parse_email_date(value):
    """Parse an RFC 5322 Date header into a UTC datetime for storage.

    PostgreSQL timestamptz accepts offsets only from -15:59 to +15:59, while
    Python's parser accepts numeric offsets up to +/-23:59. A malformed header
    such as ``+1600`` therefore parses in Python but makes PostgreSQL reject
    the INSERT. Normalize every accepted aware datetime to UTC so the stored
    value is valid and keeps the same instant. Naive dates are treated as UTC.
    Return None for missing or unparseable values.
    """
    if not value:
        return None
    if isinstance(value, bytes):
        try:
            value = value.decode("latin-1")
        except Exception:
            return None
    if isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = parsedate_to_datetime(str(value))
        except (TypeError, ValueError, OverflowError, IndexError):
            return None
    if parsed is None:
        return None
    try:
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
