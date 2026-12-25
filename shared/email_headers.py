"""Stdlib-only email header decoding shared by the API and worker."""
from email.errors import HeaderParseError
from email.header import decode_header as _split_encoded_words


def _decode_fragment(fragment, charset) -> str:
    if isinstance(fragment, str):
        return fragment
    if charset:
        try:
            return fragment.decode(charset, errors="replace")
        except (LookupError, ValueError):
            pass  # unknown or unusable charset label
    return fragment.decode("utf-8", errors="replace")


def decode_header(value) -> str:
    """Decode an email header to a plain string that PostgreSQL can store.

    Handles RFC 2047 encoded words (``=?utf-8?q?...?=``) and the
    ``email.header.Header`` objects the parser returns for raw 8-bit headers.
    Header content is controlled by the sender, so this never raises: unknown
    charsets fall back to UTF-8, undecodable encoded words are kept as written,
    and NUL characters (which PostgreSQL text rejects) are removed.
    """
    if value is None:
        return ""
    try:
        text = "".join(
            _decode_fragment(fragment, charset)
            for fragment, charset in _split_encoded_words(value)
        )
    except (HeaderParseError, ValueError):
        text = str(value)
    # Lone surrogates cannot be encoded as UTF-8, so the driver rejects them too.
    text = text.encode("utf-8", errors="replace").decode("utf-8")
    return text.replace("\x00", "")
