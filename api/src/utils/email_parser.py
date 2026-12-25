import base64
import gzip
import re
from email import message_from_bytes
from email.message import Message
from urllib.parse import unquote

from shared.email_headers import decode_header
from shared.signature import compute_signature

__all__ = [
    "attachment_data", "compute_signature", "decode_header", "decompress",
    "get_attachment_parts", "parse_email",
]

# Larger inline images are not embedded in the rendered HTML.
_MAX_EMBEDDED_IMAGE_SIZE = 1024 * 1024

# File signatures used for inline images sent as application/octet-stream.
_IMAGE_SIGNATURES = (
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"BM", "image/bmp"),
)

_CID_REFERENCE = re.compile(r"""cid:\s*<?([^"'\s<>)]+)>?""", re.IGNORECASE)


def _decode_payload(part) -> str:
    """Decode a MIME text part, falling back to UTF-8 for unknown charsets."""
    payload = part.get_payload(decode=True) or b""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except (LookupError, UnicodeError):
        return payload.decode("utf-8", errors="replace")


def decompress(raw: bytes, compressed: bool) -> bytes:
    # Handle memoryview objects from database
    if isinstance(raw, memoryview):
        raw = raw.tobytes()
    return gzip.decompress(raw) if compressed else raw


def _is_attachment(message: Message, part: Message) -> bool:
    """Whether ``part`` is a downloadable attachment of ``message``."""
    if part is message or part.get_content_maintype() == "multipart":
        return False
    return str(part.get("Content-Disposition") or "").strip().lower().startswith("attachment")


def attachment_data(part: Message) -> bytes:
    """Return the decoded content of an attachment part."""
    if part.is_multipart():  # an attached email (message/rfc822)
        return b"".join(attached.as_bytes() for attached in part.get_payload())
    return part.get_payload(decode=True) or b""


def _embedded_image(part: Message):
    """Return ``(content_id, data_url)`` for an inline image, or None."""
    content_id = str(part.get("Content-ID") or "").strip().strip("<>").strip()
    content_type = part.get_content_type()
    if not content_id or not (content_type.startswith("image/") or content_type == "application/octet-stream"):
        return None

    data = part.get_payload(decode=True)
    if not data or len(data) >= _MAX_EMBEDDED_IMAGE_SIZE:
        return None
    if content_type == "application/octet-stream":
        content_type = next((kind for magic, kind in _IMAGE_SIGNATURES if data.startswith(magic)), None)
        if content_type is None:
            return None
    return content_id.lower(), f"data:{content_type};base64,{base64.b64encode(data).decode('ascii')}"


def _embed_images(html: str, images: dict) -> str:
    """Replace ``cid:`` references with the data URL of the matching image."""
    # Some mail clients reference only the part before the "@".
    by_local_part = {content_id.split("@")[0]: url for content_id, url in images.items()}

    def replace(match):
        content_id = unquote(match.group(1)).lower()
        return images.get(content_id) or by_local_part.get(content_id.split("@")[0]) or match.group(0)

    return _CID_REFERENCE.sub(replace, html)


def _extract_body(message: Message) -> dict:
    text = ""
    html = ""
    images = {}
    attachments = []

    for part in message.walk():
        content_type = part.get_content_type()
        image = _embedded_image(part)
        if image:
            images[image[0]] = image[1]

        # Listed in the order of get_attachment_parts(), because the download
        # link addresses an attachment by its position. The body of a
        # single-part message is always shown.
        if _is_attachment(message, part):
            attachments.append({
                "filename": decode_header(part.get_filename()),
                "content_type": content_type,
                "size": len(attachment_data(part)),
            })
        elif content_type == "text/plain":
            text += _decode_payload(part)
        elif content_type == "text/html":
            html += _decode_payload(part)

    if html and images:
        html = _embed_images(html, images)
    return {"text": text, "html": html, "embedded_images": images, "attachments": attachments}


def parse_email(raw: bytes) -> dict:
    """Parse a raw email into decoded ``headers`` and ``body`` dictionaries."""
    message = message_from_bytes(raw)
    headers = {
        "subject": message.get("Subject"),
        "from": message.get("From"),
        "to": message.get("To"),
        "cc": message.get("Cc"),
        "date": message.get("Date"),
        "message_id": message.get("Message-ID"),
    }
    return {
        "headers": {name: decode_header(value) for name, value in headers.items()},
        "body": _extract_body(message),
    }


def get_attachment_parts(raw: bytes) -> list:
    """Return the MIME parts that are attachments, in message order."""
    message = message_from_bytes(raw)
    return [part for part in message.walk() if _is_attachment(message, part)]
