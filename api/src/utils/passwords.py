"""Password policy and hashing."""
import re

import bcrypt

# bcrypt only uses the first 72 bytes. Releases before 5.0 truncated silently;
# newer ones raise, so truncate here to keep existing hashes verifiable.
_BCRYPT_MAX_BYTES = 72


def _encode(password: str) -> bytes:
    return password.encode("utf-8")[:_BCRYPT_MAX_BYTES]


def meets_password_policy(password: str) -> bool:
    """At least 8 characters with an upper-case letter, a lower-case letter and a digit."""
    return len(password) >= 8 and all(re.search(p, password) for p in ("[a-z]", "[A-Z]", "[0-9]"))


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_encode(password), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(_encode(password), password_hash.encode("utf-8"))
