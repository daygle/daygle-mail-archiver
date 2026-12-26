"""IMAP helpers shared by the API and worker.

Connections always verify the server certificate (IMAPS and STARTTLS) and use a
socket timeout. To trust a private certificate authority, add it to the
container's trust store or point the standard ``SSL_CERT_FILE`` variable at it.
"""
import imaplib
import re
import ssl
from typing import Iterable, Optional

IMAP_TIMEOUT_SECONDS = 30

# UIDs per STORE/EXPUNGE command; keeps command lines well under server limits.
_UID_BATCH_SIZE = 500

# Characters that are not allowed in an unquoted IMAP atom (RFC 3501).
_NEEDS_QUOTING = re.compile(r'[\s(){}%*"\\\]\x00-\x1f\x7f]')


def quote_mailbox(name: str) -> str:
    """Quote a mailbox name when the protocol requires it.

    imaplib does not quote arguments itself, so ``Sent Items`` would otherwise be
    sent as two arguments and rejected by the server.
    """
    if name and not _NEEDS_QUOTING.search(name):
        return name
    return '"' + name.replace("\\", "\\\\").replace('"', r"\"") + '"'


def _capabilities(conn) -> set:
    """Ask the server for its capabilities.

    imaplib only refreshes ``conn.capabilities`` before login, while servers
    commonly announce extensions such as UIDPLUS afterwards.
    """
    _status, data = conn.capability()
    lines = [line for line in data if line]
    return {token.decode("ascii", "replace").upper() for line in lines for token in line.split()}


def _authenticate(conn, username: str, password: str) -> None:
    """Log in with LOGIN, or SASL PLAIN when the server disables LOGIN."""
    capabilities = _capabilities(conn)
    if "LOGINDISABLED" not in capabilities:
        conn.login(username, password)
    elif "AUTH=PLAIN" in capabilities:
        # imaplib base64-encodes the response itself; it must be raw bytes here.
        response = f"\0{username}\0{password}".encode("utf-8")
        conn.authenticate("PLAIN", lambda _challenge: response)
    else:
        raise RuntimeError("The IMAP server supports neither LOGIN nor AUTH=PLAIN")


def close(conn) -> None:
    """Log out, ignoring errors from a connection that is already unusable."""
    if conn is not None:
        try:
            conn.logout()
        except Exception:
            pass


def connect(
    host: str,
    port: int,
    username: str,
    password: str,
    *,
    use_ssl: bool,
    require_starttls: bool,
) -> imaplib.IMAP4:
    """Open an authenticated IMAP connection; the caller must ``close`` it."""
    context = ssl.create_default_context()
    if use_ssl:
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=context, timeout=IMAP_TIMEOUT_SECONDS)
    else:
        conn = imaplib.IMAP4(host, port, timeout=IMAP_TIMEOUT_SECONDS)
    try:
        if require_starttls and not use_ssl:
            conn.starttls(ssl_context=context)
        _authenticate(conn, username, password)
    except Exception:
        close(conn)
        raise
    return conn


def _check(status: str, action: str) -> None:
    if status != "OK":
        raise RuntimeError(f"IMAP server refused to {action}")


def selected_folder_number(conn, name: str) -> Optional[int]:
    """Return a number the server reported when the current folder was opened."""
    _name, data = conn.response(name)
    value = data[-1] if data else None
    return int(value) if value and value.isdigit() else None


def mailbox_key(conn, account) -> Optional[str]:
    """Identify the numbering of the selected folder, or None if not reported.

    Stored UIDs are only valid while this stays the same. UIDVALIDITY alone is
    not enough: different servers and users often share a value such as 1.
    """
    uid_validity = selected_folder_number(conn, "UIDVALIDITY")
    if uid_validity is None:
        return None
    return f"{account['username']}@{account['host'].strip().lower()}/{uid_validity}"


def delete_messages(
    conn,
    folder: str,
    uids: Iterable[int],
    *,
    account=None,
    expected_key: Optional[str] = None,
) -> None:
    """Permanently delete messages from one folder, raising if any step fails.

    With ``expected_key`` (the ``mailbox_key`` the UIDs were archived under)
    nothing is deleted when the folder was renumbered since, as the same UIDs
    would then belong to other messages.

    With UIDPLUS (RFC 4315) only the given messages are expunged. Servers without
    it only offer a folder-wide EXPUNGE, which also removes messages that another
    mail client had already flagged as deleted.
    """
    status, _ = conn.select(quote_mailbox(folder))
    _check(status, f"open folder {folder}")
    if expected_key is not None and mailbox_key(conn, account) != expected_key:
        raise RuntimeError(
            f"folder {folder} was renumbered by the mail server or belongs to another mailbox; "
            "try again after the next sync"
        )

    can_expunge_by_uid = "UIDPLUS" in _capabilities(conn)
    uids = list(uids)
    for start in range(0, len(uids), _UID_BATCH_SIZE):
        uid_set = ",".join(str(uid) for uid in uids[start:start + _UID_BATCH_SIZE])
        status, _ = conn.uid("STORE", uid_set, "+FLAGS", r"(\Deleted)")
        _check(status, f"flag messages for deletion in {folder}")
        if can_expunge_by_uid:
            status, _ = conn.uid("EXPUNGE", uid_set)
            _check(status, f"expunge messages in {folder}")
    if uids and not can_expunge_by_uid:
        status, _ = conn.expunge()
        _check(status, f"expunge messages in {folder}")
