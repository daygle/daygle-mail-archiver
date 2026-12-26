import sys
import time
import gzip
import email
import hashlib
import imaplib
import ssl
from datetime import datetime, timezone, timedelta
from collections import defaultdict
from functools import partial

import requests
from sqlalchemy.exc import IntegrityError

from alert_mailer import mailer
from db import query, execute
from disk_space import DiskSpaceMonitor
from security import decrypt_password, decrypt_oauth_secret, encrypt_password
from imap_client import ImapConnection
from mailbox_state import adopt_archived_copy, sync_position
from gmail_client import GmailClient
from o365_client import O365Client
from clamav_scanner import ClamAVScanner

from shared import alert_triggers
from shared.email_dates import parse_email_date
from shared.email_headers import decode_header
from shared.imap import delete_messages, quote_mailbox as _quote_imap_folder
from shared.signature import compute_signature

POLL_INTERVAL_FALLBACK = 300  # seconds

# PostgreSQL INTEGER column maximum is 2^31 - 1; synthetic UIDs stay below it.
_MAX_SYNTHETIC_UID = 2_147_483_646

# Retention purge drains the archive and logs in batches so a single cycle
# never loads the whole (potentially very large) table into memory.
PURGE_BATCH_SIZE = 1000
DEFAULT_LOG_RETENTION_DAYS = 0
MAX_LOG_RETENTION_DAYS = 36500
LOG_PURGE_MAX_BATCHES = 10

# An account that fails once has often recovered by the next poll, so the alert
# waits for a second failure in a row. While the account keeps failing the alert
# is repeated, in case the first one was missed or its email could not be sent.
SYNC_FAILURES_BEFORE_ALERT = 2
SYNC_ALERT_REPEAT_SECONDS = 24 * 60 * 60

# account_id -> [failed syncs in a row, time.monotonic() of the last alert or None]
_sync_failures = {}


def stable_uid(email_id: str) -> int:
    """Derive a stable, non-negative synthetic UID from a provider message id.

    Gmail/O365 identify messages by opaque string ids, but the emails table keys
    on an INTEGER `uid`. Python's built-in hash() is salted per process
    (PYTHONHASHSEED), so it produces different values across worker restarts,
    causing the same message to be re-stored under a new uid instead of being
    deduplicated by ON CONFLICT (source, folder, uid). Use SHA-256 so the mapping
    is deterministic. The result is kept below 10**9 to fit a PostgreSQL INTEGER
    column (max 2,147,483,647) and to preserve the previous value range.
    """
    digest = hashlib.sha256(email_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % (10**9)


def resolve_provider_uid(source: str, folder: str, provider_id: str) -> int:
    """Resolve a stable, collision-free synthetic UID for a provider message id.

    ``stable_uid`` derives a 30-bit hash which *can* collide once an archive
    grows past ~50k messages; a collision would make two distinct Gmail/O365
    messages share (source, folder, uid), and the emails table's ON CONFLICT
    upsert would silently overwrite one of them. To prevent that, every provider
    message claims its uid in ``email_uid_aliases``. If the primary hash is
    already taken by a different message, the next free uid is used and the
    mapping is persisted so later runs stay stable.

    Raises RuntimeError if no free uid can be found (pathological) and lets
    transient database errors propagate so the caller retries the batch.
    """
    primary = stable_uid(provider_id)

    # Claim the primary uid for this provider message. ON CONFLICT on the primary
    # key makes re-claims idempotent; a UNIQUE (source, folder, uid) conflict (the
    # primary is owned by a *different* message) raises and falls through to the scan.
    try:
        execute(
            """
            INSERT INTO email_uid_aliases (source, folder, provider_id, uid)
            VALUES (:source, :folder, :provider_id, :uid)
            ON CONFLICT (source, folder, provider_id) DO NOTHING
            """,
            {"source": source, "folder": folder, "provider_id": provider_id, "uid": primary},
        )
    except IntegrityError:
        # primary uid taken by a different message; scan for a free one below
        pass

    row = query(
        """
        SELECT uid FROM email_uid_aliases
        WHERE source = :source AND folder = :folder AND provider_id = :provider_id
        """,
        {"source": source, "folder": folder, "provider_id": provider_id},
    ).mappings().first()
    if row:
        return int(row["uid"])

    # The primary was taken by another message (or the claim raced with another
    # worker). Scan forward for the next free uid and remember the mapping.
    uid = primary
    for _ in range(1_000_000):
        uid = uid + 1 if uid < _MAX_SYNTHETIC_UID else 1
        if uid == primary:
            break
        try:
            execute(
                """
                INSERT INTO email_uid_aliases (source, folder, provider_id, uid)
                VALUES (:source, :folder, :provider_id, :uid)
                """,
                {"source": source, "folder": folder, "provider_id": provider_id, "uid": uid},
            )
            log_error(
                source,
                f"UID collision resolved for provider message {provider_id}: {primary} -> {uid}",
                level="warning",
            )
            return uid
        except IntegrityError:
            continue  # taken by another message; keep scanning

    raise RuntimeError(f"Could not allocate a synthetic UID for provider message {provider_id}")


def _ensure_worker_schema():
    """Create what the worker needs that may be missing on pre-update databases.

    db/schema.sql is the source of truth and is re-applied by update.sh, but
    running this here keeps an upgraded-but-not-yet-migrated deployment working.
    """
    try:
        execute("ALTER TABLE fetch_state ADD COLUMN IF NOT EXISTS mailbox_key TEXT")
        execute(
            """
            CREATE TABLE IF NOT EXISTS email_uid_aliases (
                source TEXT NOT NULL,
                folder TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                uid INTEGER NOT NULL,
                PRIMARY KEY (source, folder, provider_id),
                UNIQUE (source, folder, uid)
            )
            """
        )
    except Exception as e:
        log_error("Worker", f"Failed to ensure worker schema: {e}")


def _parse_quoted_imap_token(value: str):
    if not value or value[0] != '"':
        return None, 0
    out = []
    i = 1
    while i < len(value):
        ch = value[i]
        if ch == "\\":
            if i + 1 >= len(value):
                return None, 0
            out.append(value[i + 1])
            i += 2
            continue
        if ch == '"':
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    return None, 0


def _parse_list_mailbox(mbox):
    mbox_str = (
        mbox.decode("utf-8", errors="replace")
        if isinstance(mbox, (bytes, bytearray))
        else str(mbox)
    )
    mbox_str = mbox_str.strip()
    if not mbox_str.startswith("("):
        return None

    flags_end = mbox_str.find(")")
    if flags_end <= 0:
        return None
    flags_str = mbox_str[1:flags_end]
    remainder = mbox_str[flags_end + 1 :].lstrip()
    if not remainder:
        return None

    if remainder.startswith("NIL"):
        remainder = remainder[3:].lstrip()
    elif remainder.startswith('"'):
        _, consumed = _parse_quoted_imap_token(remainder)
        if consumed == 0:
            return None
        remainder = remainder[consumed:].lstrip()
    else:
        return None

    if not remainder:
        return None

    folder = remainder.strip()
    if folder.startswith('"'):
        parsed_folder, consumed = _parse_quoted_imap_token(folder)
        if consumed == 0 or folder[consumed:].strip():
            return None
        folder = parsed_folder

    return {f.lower() for f in flags_str.split()}, folder

# Initialise ClamAV scanner (singleton)
clamav_scanner = None

def get_clamav_scanner():
    """Get or initialise the ClamAV scanner."""
    global clamav_scanner
    if clamav_scanner is None:
        clamav_scanner = ClamAVScanner()
    return clamav_scanner

def log_error(source: str, message: str, details: str = "", level: str = "error"):
    """Log an entry to the database.

    Never raises: logging is best-effort and must not itself take the worker
    down (it is frequently called *because* the database is unavailable). On
    failure the message falls back to stderr so it still reaches container logs.
    """
    try:
        execute(
            """
            INSERT INTO logs (timestamp, level, source, message, details)
            VALUES (:ts, :level, :source, :message, :details)
            """,
            {
                "ts": datetime.now(timezone.utc),
                "level": level,
                "source": source,
                "message": message[:500],
                "details": details[:4000],
            },
        )
    except Exception:
        try:
            print(f"[{level.upper()}] {source}: {message}", file=sys.stderr)
        except Exception:
            pass


def create_alert(alert_type: str, title: str, message: str, details: str = None, trigger_key: str = None):
    """Create and email a system alert; see :func:`shared.alert_triggers.create_alert`."""
    alert_triggers.create_alert(
        alert_type, title, message, details, trigger_key,
        query=query, execute=execute,
        on_error=lambda error: log_error("Alert", error, level="warning"),
        on_created=mailer.enqueue,
    )


def update_heartbeat(account_id: int):
    execute(
        """
        UPDATE fetch_accounts
        SET last_heartbeat = :ts
        WHERE id = :id
        """,
        {"ts": datetime.now(timezone.utc), "id": account_id},
    )

def update_success(account_id: int):
    execute(
        """
        UPDATE fetch_accounts
        SET last_success = :ts, last_error = NULL
        WHERE id = :id
        """,
        {"ts": datetime.now(timezone.utc), "id": account_id},
    )

def update_error(account_id: int, msg: str):
    execute(
        """
        UPDATE fetch_accounts
        SET last_error = :msg
        WHERE id = :id
        """,
        {"msg": msg[:500], "id": account_id},
    )

def get_accounts():
    rows = query(
        """
        SELECT id, name, host, port, username, password_encrypted,
               use_ssl, require_starttls, poll_interval_seconds,
               delete_after_processing, expunge_deleted, enabled, account_type, last_success
        FROM fetch_accounts
        WHERE enabled = TRUE
        """
    ).mappings().all()
    return rows

def set_last_uid(account_id: int, folder: str, uid: int):
    execute(
        """
        INSERT INTO fetch_state (account_id, folder, last_uid)
        VALUES (:id, :folder, :uid)
        ON CONFLICT (account_id, folder)
        DO UPDATE SET last_uid = EXCLUDED.last_uid
        """,
        {"id": account_id, "folder": folder, "uid": uid},
    )

def store_email(
    source: str,
    folder: str,
    uid: int,
    email_bytes: bytes,
) -> bool:
    """
    Store email in the database with virus scanning.

    Args:
        source: Email source/account name
        folder: Email folder
        uid: Email UID
        email_bytes: Raw email content

    Returns:
        True if email was stored, False if rejected due to virus
    """
    scanner = get_clamav_scanner()
    signature = compute_signature(email_bytes)
    # After a mailbox was renumbered its messages arrive again. One that was
    # never scanned continues below, which updates the adopted record.
    needs_no_scan = adopt_archived_copy(source, folder, uid, signature)
    if needs_no_scan is not None and (needs_no_scan or not scanner.requires_scan()):
        return True

    # Parse email once for efficiency
    msg = email.message_from_bytes(email_bytes)
    subject = decode_header(msg.get("Subject", ""))
    sender_raw = msg.get("From")
    sender = decode_header(sender_raw) if sender_raw is not None else None
    # Combine To/Cc into recipients string
    recipients_list = []
    for h in ("To", "Cc"):
        vals = msg.get_all(h, [])
        if vals:
            recipients_list.extend(decode_header(v) for v in vals)
    recipients = ", ".join(recipients_list) if recipients_list else None
    date_raw = msg.get("Date")
    date_header = decode_header(date_raw) if date_raw is not None else None
    # Parse the RFC822 date string into a UTC datetime. Normalization keeps
    # malformed offsets PostgreSQL rejects (e.g. +1600) out of INSERT params.
    date_parsed = parse_email_date(date_header)
    message_id_raw = msg.get("Message-ID")
    message_id = decode_header(message_id_raw) if message_id_raw is not None else None

    compressed_bytes = gzip.compress(email_bytes)

    # Default flags
    virus_scanned = False
    virus_detected = False
    virus_name = None
    scan_timestamp = None
    quarantined = False

    if scanner.requires_scan():
        virus_detected, virus_name, scan_timestamp, virus_scanned = scanner.scan(email_bytes)
        if not virus_scanned and not scanner.exceeds_scan_limit(email_bytes):
            # Do not silently archive an email when ClamAV is enabled but the
            # scan could not complete. Raising preserves the provider cursor so
            # the message is retried after ClamAV recovers. Messages over the
            # configured scan size can never be scanned, so they are archived
            # and stay marked as unscanned.
            raise RuntimeError("ClamAV scan did not complete; email was not archived")

        if virus_detected:
            action = scanner.get_action()
            log_error(
                source,
                f"Virus detected in email: {virus_name}",
                f"Subject: {subject or 'N/A'}, UID: {uid}, Folder: {folder}, Action: {action}",
                level="warning",
            )

            alert_details = f"""Virus: {virus_name}
Subject: {subject or 'N/A'}
From: {sender or 'Unknown'}
Account: {source}
Folder: {folder}
UID: {uid}
Action Taken: {action}"""

            create_alert(
                'error',
                'Virus Detected in Email',
                f'Malicious email detected: {virus_name}',
                alert_details,
                'virus_detected',
            )

            if action == 'reject':
                log_error(
                    source,
                    f"Email rejected due to virus: {virus_name}",
                    f"UID: {uid}, Folder: {folder}",
                    level="info",
                )
                return False

            if action == 'quarantine' and scanner._quarantine_in_db:
                # Store the (optionally encrypted) bytes in quarantined_emails
                try:
                    raw_to_store = compressed_bytes
                    if scanner._quarantine_encrypt and scanner._quarantine_key:
                        try:
                            raw_to_store = scanner._quarantine_key.encrypt(raw_to_store)
                        except Exception as e:
                            log_error(source, f"Failed to encrypt quarantined data: {e}")
                            # fall through to store unencrypted if encryption fails
                    try:
                        expires_at = datetime.now(timezone.utc) + timedelta(days=int(scanner._quarantine_retention_days))
                    except (TypeError, ValueError, OverflowError):
                        expires_at = None

                    execute(
                        """
                        INSERT INTO quarantined_emails
                        (original_source, original_folder, original_uid, subject, sender, recipients, date, date_parsed, message_id, raw_email, signature, compressed, virus_name, virus_scanned, virus_detected, scan_timestamp, reason, quarantined_at, expires_at, quarantined_by)
                        VALUES (:source, :folder, :uid, :subject, :sender, :recipients, :date, :date_parsed, :message_id, :raw_email, :signature, :compressed, :virus_name, TRUE, TRUE, :scan_timestamp, :reason, NOW(), :expires_at, :quarantined_by)
                        ON CONFLICT DO NOTHING
                        """,
                        {
                            "source": source,
                            "folder": folder,
                            "uid": uid,
                            "subject": subject,
                            "sender": sender,
                            "recipients": recipients,
                            "date": date_header,
                            "date_parsed": date_parsed,
                            "message_id": message_id,
                            "raw_email": raw_to_store,
                            "signature": signature,
                            "compressed": True,
                            "virus_name": virus_name,
                            "scan_timestamp": scan_timestamp,
                            "reason": 'quarantined by ClamAV',
                            "expires_at": expires_at,
                            "quarantined_by": 'clamav',
                        },
                    )
                    quarantined = True
                except Exception as e:
                    log_error(source, f"Failed to quarantine email: {e}")
                    # Do not advance fetch state after a quarantine DB failure;
                    # re-raise so the message is retried on the next poll instead
                    # of being silently lost.
                    raise

    # Insert into emails table (store compressed bytes unless quarantined)
    if not quarantined:
        try:
            execute(
                """
                INSERT INTO emails (source, folder, uid, subject, sender, recipients, date, date_parsed, message_id, raw_email, signature, compressed, virus_scanned, virus_detected, virus_name, scan_timestamp, quarantined)
                VALUES (:source, :folder, :uid, :subject, :sender, :recipients, :date, :date_parsed, :message_id, :raw_email, :signature, :compressed, :virus_scanned, :virus_detected, :virus_name, :scan_timestamp, :quarantined)
                ON CONFLICT (source, folder, uid) DO UPDATE SET
                    subject = EXCLUDED.subject,
                    sender = EXCLUDED.sender,
                    recipients = EXCLUDED.recipients,
                    date = EXCLUDED.date,
                    date_parsed = EXCLUDED.date_parsed,
                    message_id = EXCLUDED.message_id,
                    raw_email = EXCLUDED.raw_email,
                    signature = COALESCE(EXCLUDED.signature, emails.signature),
                    compressed = EXCLUDED.compressed,
                    -- Never erase a completed scan if a retry/re-fetch has no
                    -- fresh result (for example while scanning is disabled).
                    virus_scanned = CASE
                        WHEN EXCLUDED.virus_scanned THEN TRUE
                        WHEN emails.signature IS NOT NULL
                             AND EXCLUDED.signature IS NOT NULL
                             AND emails.signature = EXCLUDED.signature
                            THEN emails.virus_scanned
                        ELSE FALSE
                    END,
                    virus_detected = CASE
                        WHEN EXCLUDED.virus_scanned THEN EXCLUDED.virus_detected
                        WHEN emails.signature IS NOT NULL
                             AND EXCLUDED.signature IS NOT NULL
                             AND emails.signature = EXCLUDED.signature
                            THEN emails.virus_detected
                        ELSE FALSE
                    END,
                    virus_name = CASE
                        WHEN EXCLUDED.virus_scanned THEN EXCLUDED.virus_name
                        WHEN emails.signature IS NOT NULL
                             AND EXCLUDED.signature IS NOT NULL
                             AND emails.signature = EXCLUDED.signature
                            THEN emails.virus_name
                        ELSE NULL
                    END,
                    scan_timestamp = CASE
                        WHEN EXCLUDED.virus_scanned THEN EXCLUDED.scan_timestamp
                        WHEN emails.signature IS NOT NULL
                             AND EXCLUDED.signature IS NOT NULL
                             AND emails.signature = EXCLUDED.signature
                            THEN emails.scan_timestamp
                        ELSE NULL
                    END,
                    quarantined = EXCLUDED.quarantined
                """,
                {
                    "source": source,
                    "folder": folder,
                    "uid": uid,
                    "subject": subject,
                    "sender": sender,
                    "recipients": recipients,
                    "date": date_header,
                    "date_parsed": date_parsed,
                    "message_id": message_id,
                    "raw_email": compressed_bytes,
                    "signature": signature,
                    "compressed": True,
                    "virus_scanned": virus_scanned,
                    "virus_detected": virus_detected,
                    "virus_name": virus_name,
                    "scan_timestamp": scan_timestamp,
                    "quarantined": quarantined,
                },
            )
        except Exception as e:
            log_error(source, f"Failed to store email in database: {e}")
            # Re-raise so callers do NOT advance last_uid / the sync token; the
            # email is retried on the next poll instead of being skipped forever.
            raise

    return True

def _record_sync_failure(account, error: Exception):
    """Count a failed sync and raise an alert when the account stays broken."""
    failure = _sync_failures.setdefault(account["id"], [0, None])
    failure[0] += 1
    count, last_alert = failure
    now = time.monotonic()
    if count < SYNC_FAILURES_BEFORE_ALERT:
        return
    if last_alert is not None and now - last_alert < SYNC_ALERT_REPEAT_SECONDS:
        return

    failure[1] = now
    create_alert(
        "error",
        "Account Sync Failed",
        f"Account '{account['name']}' did not sync completely: {str(error)[:500]}",
        f"Account type: {account.get('account_type', 'imap')}\nFailed syncs in a row: {count}",
        "account_sync_error",
    )


def _forget_inactive_accounts(accounts):
    """Drop failure counts of accounts that were disabled or deleted."""
    for account_id in _sync_failures.keys() - {account["id"] for account in accounts}:
        del _sync_failures[account_id]


def process_account(account):
    account_id = account["id"]
    name = account["name"]
    account_type = account.get("account_type", "imap")
    source = name  # used as source label in emails table

    update_heartbeat(account_id)

    try:
        if account_type == "imap":
            process_imap_account(account)
        elif account_type == "gmail":
            process_gmail_account(account)
        elif account_type == "o365":
            process_o365_account(account)
        else:
            raise ValueError(f"Unknown account type: {account_type}")
        
        update_success(account_id)
        _sync_failures.pop(account_id, None)

    except Exception as e:
        msg = f"Error processing account {account_id}: {e}"
        log_error(source, msg)
        update_error(account_id, msg)
        _record_sync_failure(account, e)


def _is_transient_network_error(error: Exception) -> bool:
    """Whether an IMAP failure is worth retrying straight away."""
    # socket.gaierror and socket.timeout are OSError subclasses. A certificate
    # that fails verification will not start verifying on the next attempt.
    if isinstance(error, ssl.SSLCertVerificationError):
        return False
    if isinstance(error, (OSError, imaplib.IMAP4.abort)):
        return True
    message = str(error)
    return any(
        text in message
        for text in ("Network is unreachable", "Temporary failure in name resolution", "timed out")
    )


def process_imap_account(account):
    """Process IMAP account"""
    account_id = account["id"]
    source = account["name"]

    try:
        password = decrypt_password(account["password_encrypted"])
    except Exception as e:
        # Raise so process_account records the failure instead of marking the
        # account as successfully synced.
        raise RuntimeError(f"Failed to decrypt password for account {account_id}: {e}") from e

    # Retry the whole pass to tolerate transient network/DNS issues (e.g. during
    # a server reboot). Progress is saved per folder, so a retry resumes.
    max_attempts = 5
    backoff = 1
    for attempt in range(1, max_attempts + 1):
        try:
            with ImapConnection.for_account(account, password) as conn:
                _sync_imap_mailboxes(conn, account)
            return
        except Exception as e:
            if not _is_transient_network_error(e):
                raise
            log_error(
                source,
                f"Network error processing IMAP account {account_id} (attempt {attempt}/{max_attempts}): {e}",
                level="warning",
            )
            if attempt == max_attempts:
                raise
            time.sleep(backoff)
            backoff *= 2


def _sync_imap_mailboxes(conn, account):
    """Archive new messages from every selectable mailbox of an account."""
    status, mailboxes = conn.list()
    if status != "OK":
        raise RuntimeError(f"LIST failed: {status}")

    fetch_failures = []
    for mbox in mailboxes:
        parsed = _parse_list_mailbox(mbox) if mbox is not None else None
        if not parsed:
            continue
        flags, folder = parsed
        if "\\noselect" in flags or "\\nonexistent" in flags:
            continue
        failure = _sync_imap_folder(conn, account, folder)
        if failure:
            fetch_failures.append(failure)

    # Reported only after the remaining folders were synced, so one unreadable
    # message cannot hold up the rest of the account.
    if fetch_failures:
        raise RuntimeError("; ".join(fetch_failures))


def _sync_imap_folder(conn, account, folder: str):
    """Archive the new messages of one folder.

    Returns a description of the message the server failed to deliver, or None.
    The folder stops there: advancing past that UID would skip it forever.
    """
    account_id = account["id"]
    source = account["name"]
    delete_after_processing = account.get("delete_after_processing", False)

    # Open the folder read-only unless messages need to be deleted
    try:
        status, _ = conn.select(_quote_imap_folder(folder), readonly=not delete_after_processing)
    except imaplib.IMAP4.abort:
        raise  # the connection is gone; let the caller reconnect
    except imaplib.IMAP4.error:
        return None
    if status != "OK":
        return None

    last_uid, restarted = sync_position(conn, account, folder)
    if restarted:
        log_error(
            source,
            f"Folder {folder} was renumbered by the mail server or now belongs to another mailbox; "
            "reading it again from the start so no mail is missed",
            level="warning",
        )
    status, data = conn.uid("SEARCH", None, f"(UID {last_uid + 1}:*)" if last_uid > 0 else "ALL")
    if status != "OK" or not data or not data[0]:
        return None

    # "n:*" always matches the newest message, even when it is already archived.
    # Ascending order makes the highest stored UID a safe resume point.
    uids = sorted(uid for uid in map(int, data[0].split()) if uid > last_uid)
    max_uid = last_uid
    failure = None
    try:
        for uid in uids:
            status, email_data = conn.uid("FETCH", str(uid), "(RFC822)")
            if status != "OK":
                failure = f"Server failed to return message UID {uid} in folder {folder}: {status}"
                break
            raw = next((part[1] for part in email_data or [] if isinstance(part, tuple)), None)
            if raw is None:
                continue  # expunged between SEARCH and FETCH

            store_email(source, folder, uid, raw)
            max_uid = uid

            if delete_after_processing:
                # Without expunge the message stays flagged but may still be
                # visible in mail clients.
                try:
                    conn.uid("STORE", str(uid), "+FLAGS", "(\\Deleted)")
                except Exception as e:
                    log_error(source, f"Failed to mark UID {uid} as deleted in folder {folder}: {e}")
    finally:
        # Keep the progress made before any failure so the next run resumes
        # after the last archived message instead of refetching the folder.
        if max_uid > last_uid:
            set_last_uid(account_id, folder, max_uid)

    # Not limited to polls that archived something: messages whose expunge
    # failed earlier are still flagged and would otherwise wait for new mail.
    if delete_after_processing and account.get("expunge_deleted", False):
        try:
            conn.expunge()
        except Exception as e:
            log_error(source, f"Failed to expunge folder {folder}: {e}")
    return failure


def process_gmail_account(account):
    """Process Gmail account via API"""
    client_class = partial(GmailClient, last_success=account.get("last_success"))
    _process_api_account(account, "gmail", "Gmail", client_class, "get_message_raw", "get_sync_token", "sync token")


def process_o365_account(account):
    """Process Office 365 account via Graph API"""
    _process_api_account(account, "o365", "Office 365", O365Client, "get_message_mime", "get_delta_link", "delta link")


def _process_api_account(account, account_type, label, client_class, fetch_method, token_method, token_label):
    """Archive new messages from an API provider and advance its sync token.

    Any failure (network, provider, or database) keeps the token unchanged, so
    the failed message is retried on the next run instead of being skipped by
    the incremental sync.
    """
    account_id = account["id"]
    source = account["name"]
    folder = "INBOX"
    delete_after_processing = account.get("delete_after_processing", False)

    access_token = get_valid_token(account_id, account_type)
    if not access_token:
        raise RuntimeError(f"Failed to get valid {label} access token")

    client = client_class(access_token)
    fetch_raw = getattr(client, fetch_method)

    for email_id in client.fetch_new_emails(get_last_sync_token(account_id, folder)):
        try:
            raw_email = fetch_raw(email_id)
            if not raw_email:
                raise RuntimeError("the provider returned an empty message")

            # Collision-safe stable uid for this provider message
            uid = resolve_provider_uid(source, folder, email_id)
            store_email(source, folder, uid, raw_email)

            if delete_after_processing and not client.delete_message(email_id):
                log_error(source, f"Failed to delete {label} email {email_id}")
        except Exception as e:
            if _is_missing_message(e):
                # Deleted or moved between listing and download: there is
                # nothing left to archive, and retrying can never succeed.
                log_error(source, f"{label} email {email_id} no longer exists; skipped", level="warning")
                continue
            log_error(source, f"Failed to fetch {label} email {email_id}: {e}")
            raise RuntimeError(
                f"One or more {label} emails failed for account {account_id}; {token_label} not advanced"
            ) from e

    new_token = getattr(client, token_method)()
    if new_token:
        set_last_sync_token(account_id, folder, new_token)


def _is_missing_message(error: Exception) -> bool:
    response = getattr(error, "response", None)
    return (
        isinstance(error, requests.exceptions.HTTPError)
        and response is not None
        and response.status_code in (404, 410)
    )


def get_last_sync_token(account_id: int, folder: str) -> str:
    """Get last sync token (for Gmail/O365 delta sync)"""
    row = query(
        """
        SELECT last_sync_token
        FROM fetch_state
        WHERE account_id = :id AND folder = :folder
        """,
        {"id": account_id, "folder": folder},
    ).mappings().first()

    if row and row["last_sync_token"]:
        return row["last_sync_token"]
    return None


def set_last_sync_token(account_id: int, folder: str, token: str):
    """Store sync token for next delta sync"""
    execute(
        """
        INSERT INTO fetch_state (account_id, folder, last_sync_token)
        VALUES (:id, :folder, :token)
        ON CONFLICT (account_id, folder)
        DO UPDATE SET last_sync_token = EXCLUDED.last_sync_token
        """,
        {"id": account_id, "folder": folder, "token": token},
    )

def get_valid_token(account_id: int, account_type: str) -> str:
    """Get valid OAuth access token, refreshing if necessary"""
    # Get token from database
    row = query(
        """
        SELECT oauth_access_token, oauth_refresh_token, oauth_token_expiry,
               oauth_client_id, oauth_client_secret
        FROM fetch_accounts
        WHERE id = :id
        """,
        {"id": account_id}
    ).mappings().first()
    
    if not row or not row["oauth_access_token"]:
        return None
    
    # Decrypt tokens
    try:
        access_token = decrypt_password(row["oauth_access_token"])
        refresh_token = decrypt_password(row["oauth_refresh_token"]) if row["oauth_refresh_token"] else None
    except Exception:
        return None
    
    # Check if token is expired
    now = datetime.now(timezone.utc)
    expiry = row["oauth_token_expiry"]
    
    # If token is still valid (with 5 minute buffer), return it
    if expiry and expiry > now + timedelta(minutes=5):
        return access_token
    
    # Token expired or about to expire, refresh it
    if not refresh_token:
        return None
    
    try:
        if account_type == "gmail":
            token_url = "https://oauth2.googleapis.com/token"
        elif account_type == "o365":
            token_url = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
        else:
            return None

        # Retry network requests transient failures (e.g. during server reboot / network flaps)
        max_attempts = 5
        backoff = 1
        for attempt in range(1, max_attempts + 1):
            try:
                response = requests.post(
                    token_url,
                    data={
                        "client_id": row["oauth_client_id"],
                        "client_secret": decrypt_oauth_secret(row["oauth_client_secret"]),
                        "refresh_token": refresh_token,
                        "grant_type": "refresh_token"
                    },
                    timeout=30,
                )
                response.raise_for_status()
                break
            except (requests.exceptions.RequestException, OSError) as e:
                log_error("OAuth", f"Error refreshing token for account {account_id} (attempt {attempt}/{max_attempts}): {e}", level="warning")
                # A rejected request (revoked grant, wrong secret) stays rejected;
                # only throttling and server-side failures are worth retrying.
                status_code = getattr(getattr(e, "response", None), "status_code", None)
                permanent = status_code is not None and 400 <= status_code < 500 and status_code not in (408, 429)
                if permanent or attempt == max_attempts:
                    raise
                time.sleep(backoff)
                backoff *= 2
        token_data = response.json()
        
        new_access_token = token_data.get("access_token")
        new_refresh_token = token_data.get("refresh_token", refresh_token)
        expires_in = token_data.get("expires_in", 3600)
        new_expiry = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
        
        # Encrypt and store new tokens
        encrypted_access = encrypt_password(new_access_token)
        encrypted_refresh = encrypt_password(new_refresh_token)
        
        execute(
            """
            UPDATE fetch_accounts
            SET oauth_access_token = :access_token,
                oauth_refresh_token = :refresh_token,
                oauth_token_expiry = :expiry
            WHERE id = :id
            """,
            {
                "access_token": encrypted_access,
                "refresh_token": encrypted_refresh,
                "expiry": new_expiry,
                "id": account_id
            }
        )
        
        return new_access_token
        
    except Exception as e:
        log_error("OAuth", f"Failed to refresh token for account {account_id}: {e}")
        return None

def get_settings():
    rows = query("SELECT key, value FROM settings").mappings().all()
    return {r["key"]: r["value"] for r in rows}

def _delete_from_mail_servers(records, accounts_by_name, source_key="source", folder_key="folder", uid_key="uid"):
    """Best-effort deletion of archived messages from their mail servers.

    Only IMAP accounts are supported today; Gmail/O365 deletion during retention
    would require per-account OAuth token management and is skipped (the archived
    copy is removed from the database regardless). Failures are logged per source.
    """
    records_by_source = defaultdict(list)
    for rec in records:
        records_by_source[rec[source_key]].append(rec)

    for source, recs in records_by_source.items():
        account = accounts_by_name.get(source)
        if not account:
            continue

        if account.get("account_type", "imap") != "imap":
            continue

        # Negative UIDs (e.g. imports) have no known copy on the server
        uids_by_folder = defaultdict(list)
        for rec in recs:
            if rec[uid_key] and rec[uid_key] > 0:
                uids_by_folder[rec[folder_key]].append(rec[uid_key])
        if not uids_by_folder:
            continue

        try:
            password = decrypt_password(account["password_encrypted"])
            states = query(
                "SELECT folder, mailbox_key FROM fetch_state WHERE account_id = :id",
                {"id": account["id"]},
            ).mappings().all()
            keys = {state["folder"]: state["mailbox_key"] for state in states}
            with ImapConnection.for_account(account, password) as conn:
                for folder, uids in uids_by_folder.items():
                    try:
                        delete_messages(conn, folder, uids, account=account, expected_key=keys.get(folder))
                    except Exception as e:
                        log_error("Retention", f"Failed to delete from IMAP folder {folder}: {e}")
        except Exception as e:
            log_error("Retention", f"Failed to delete from mail server {source}: {e}")


def purge_old_logs(settings=None):
    """Delete system logs older than the configured retention period.

    Returns the number of deleted log rows. A value of 0 disables log purging.
    Invalid values are logged and skipped so a bad setting never deletes the
    whole log table or stops the worker.
    """
    if settings is None:
        settings = get_settings()

    raw_days = settings.get("log_retention_days", str(DEFAULT_LOG_RETENTION_DAYS))
    try:
        retention_days = int(raw_days)
    except (TypeError, ValueError):
        retention_days = -1

    if retention_days != 0 and not 1 <= retention_days <= MAX_LOG_RETENTION_DAYS:
        log_error("Retention", f"Invalid log_retention_days setting: {raw_days!r}")
        return 0
    if retention_days == 0:
        return 0

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    total_deleted = 0
    # Bound each cycle so a large backlog cannot delay account polling for too
    # long. Any remaining expired rows are removed on the next cycle.
    for _ in range(LOG_PURGE_MAX_BATCHES):
        batch = query(
            """
            SELECT id
            FROM logs
            WHERE timestamp < :cutoff
            ORDER BY timestamp, id
            LIMIT :batch
            """,
            {"cutoff": cutoff, "batch": PURGE_BATCH_SIZE},
        ).mappings().all()
        if not batch:
            break

        ids = [row["id"] for row in batch]
        execute("DELETE FROM logs WHERE id = ANY(:ids)", {"ids": ids})
        total_deleted += len(ids)

    if total_deleted:
        log_error(
            "Retention",
            f"Purged {total_deleted} logs older than {retention_days} days",
            level="info",
        )
    return total_deleted


def run_retention():
    """Run each retention task independently so one failure cannot block others."""
    settings = get_settings()
    try:
        purge_old_logs(settings)
    except Exception as e:
        log_error("Retention", f"Failed to purge old logs: {e}")
    try:
        purge_old_emails(settings)
    except Exception as e:
        log_error("Worker", f"Unexpected error during retention purge: {e}")
    try:
        purge_expired_quarantine(settings)
    except Exception as e:
        log_error("Quarantine", f"Failed to purge quarantined emails: {e}")


def _get_accounts_by_name():
    """Return every fetch account by name, for deletion on the mail servers."""
    accounts = query(
        """
        SELECT id, name, account_type, host, port, username, password_encrypted,
               use_ssl, require_starttls
        FROM fetch_accounts
        """
    ).mappings().all()
    return {account["name"]: account for account in accounts}


def purge_old_emails(settings=None):
    if settings is None:
        settings = get_settings()

    enable_purge = settings.get("enable_purge", "false").lower() == "true"
    if not enable_purge:
        return

    delete_from_mail_server = settings.get("retention_delete_from_mail_server", "false").lower() == "true"

    # Malformed retention settings must not crash the whole worker loop, and a
    # value below 1 would put the cutoff at (or after) now and purge everything.
    try:
        retention_value = int(settings.get("retention_value", 1))
    except (TypeError, ValueError):
        retention_value = 0
    if retention_value < 1:
        log_error("Retention", f"Invalid retention_value setting: {settings.get('retention_value')!r}")
        return

    retention_unit = settings.get("retention_unit", "years")
    days_per_unit = {"days": 1, "months": 30, "years": 365}.get(retention_unit)  # approximate
    if days_per_unit is None:
        log_error("Retention", f"Invalid retention_unit setting: {retention_unit!r}")
        return

    now = datetime.now(timezone.utc)
    try:
        cutoff = now - timedelta(days=retention_value * days_per_unit)
    except OverflowError:
        # Further back than datetime can express: nothing can be that old.
        cutoff = datetime.min.replace(tzinfo=timezone.utc)

    accounts_by_name = _get_accounts_by_name() if delete_from_mail_server else {}

    # Delete expired emails in batches so a very large archive is drained over a
    # few cycles instead of loading every expired row into memory at once.
    total_deleted = 0
    while True:
        batch = query(
            """
            SELECT id, source, folder, uid
            FROM emails
            WHERE created_at < :cutoff
            ORDER BY id
            LIMIT :batch
            """,
            {"cutoff": cutoff, "batch": PURGE_BATCH_SIZE},
        ).mappings().all()
        if not batch:
            break

        # Delete from mail servers if enabled
        if delete_from_mail_server:
            _delete_from_mail_servers(batch, accounts_by_name)

        execute("DELETE FROM emails WHERE id = ANY(:ids)", {"ids": [r["id"] for r in batch]})
        total_deleted += len(batch)

    # Prune provider-uid mappings for messages that no longer exist, keeping the
    # alias table bounded by the live archive.
    if total_deleted > 0:
        try:
            execute(
                """
                DELETE FROM email_uid_aliases a
                WHERE NOT EXISTS (
                    SELECT 1 FROM emails e
                    WHERE e.source = a.source AND e.folder = a.folder AND e.uid = a.uid
                )
                AND NOT EXISTS (
                    SELECT 1 FROM quarantined_emails q
                    WHERE q.original_source = a.source
                      AND q.original_folder = a.folder
                      AND q.original_uid = a.uid
                )
                """
            )
        except Exception as e:
            log_error("Retention", f"Failed to prune uid aliases: {e}")

    # Track deletion statistics
    if total_deleted > 0:
        execute(
            """
            INSERT INTO deletion_stats (deletion_date, deletion_type, count, deleted_from_mail_server)
            VALUES (CURRENT_DATE, 'retention', :count, :deleted_from_server)
            ON CONFLICT (deletion_date, deletion_type, deleted_from_mail_server)
            DO UPDATE SET count = deletion_stats.count + EXCLUDED.count
            """,
            {"count": total_deleted, "deleted_from_server": delete_from_mail_server},
        )
        log_error("Retention", f"Purged {total_deleted} old emails (delete_from_server={delete_from_mail_server})", level="info")


def purge_expired_quarantine(settings=None):
    """Delete quarantined emails whose own retention period is over.

    Runs even when purging of archived emails is off. Copies on the mail server
    are only deleted when that purging is on too: the option belongs to it, so
    it must not take effect on its own.
    """
    if settings is None:
        settings = get_settings()

    delete_from_mail_server = (
        settings.get("enable_purge", "false").lower() == "true"
        and settings.get("retention_delete_from_mail_server", "false").lower() == "true"
    )
    now = datetime.now(timezone.utc)
    try:
        retention_days = int(settings.get("clamav_quarantine_retention_days", "90"))
        if retention_days < 1:
            raise ValueError("retention must be at least one day")
        cutoff = now - timedelta(days=retention_days)
    except (TypeError, ValueError, OverflowError):
        retention_days = 90
        cutoff = now - timedelta(days=retention_days)

    # expires_at already includes the retention period; records without one
    # (manual quarantine) expire that many days after they were quarantined.
    expired = query(
        """
        SELECT id, original_source, original_folder, original_uid
        FROM quarantined_emails
        WHERE expires_at < :now OR (expires_at IS NULL AND quarantined_at < :cutoff)
        """,
        {"now": now, "cutoff": cutoff},
    ).mappings().all()
    if not expired:
        return

    if delete_from_mail_server:
        _delete_from_mail_servers(
            expired,
            _get_accounts_by_name(),
            source_key="original_source",
            folder_key="original_folder",
            uid_key="original_uid",
        )

    deleted = execute(
        "DELETE FROM quarantined_emails WHERE id = ANY(:ids)",
        {"ids": [row["id"] for row in expired]},
    ).rowcount
    if not deleted:
        return

    execute(
        """
        INSERT INTO deletion_stats (deletion_date, deletion_type, count, deleted_from_mail_server)
        VALUES (CURRENT_DATE, 'quarantine', :count, :deleted_from_server)
        ON CONFLICT (deletion_date, deletion_type, deleted_from_mail_server)
        DO UPDATE SET count = deletion_stats.count + EXCLUDED.count
        """,
        {"count": deleted, "deleted_from_server": delete_from_mail_server},
    )
    log_error(
        "Quarantine",
        f"Purged {deleted} expired quarantined emails (retention {retention_days} days, "
        f"delete_from_server={delete_from_mail_server})",
        level="info",
    )


def main_loop():
    # Track last processing time for each account
    last_processed = {}

    while True:
        try:
            # Idempotent and cheap (metadata lookup once the table exists). Re-run
            # each cycle so a transient failure at startup (e.g. DB briefly down)
            # cannot permanently break Gmail/O365 accounts until a restart.
            _ensure_worker_schema()
            accounts = get_accounts()
            _forget_inactive_accounts(accounts)
        except Exception as e:
            # A database outage must not kill the worker; keep polling.
            log_error("Worker", f"Failed to load fetch accounts: {e}")
            time.sleep(60)
            continue

        now = time.time()

        for account in accounts:
            account_id = account["id"]
            poll_interval = account["poll_interval_seconds"] or POLL_INTERVAL_FALLBACK

            # Check if this account is due for processing
            last_run = last_processed.get(account_id, 0)
            time_since_last = now - last_run

            if time_since_last >= poll_interval:
                try:
                    process_account(account)
                except Exception as e:
                    # Belt-and-braces: process_account handles its own errors, but
                    # nothing here may take the whole worker down.
                    log_error("Worker", f"Unexpected error processing account {account_id}: {e}")
                last_processed[account_id] = now

        # Purge old emails and logs after processing all accounts (run once per
        # cycle, even when no accounts are configured). Batched internally;
        # failures are logged, never fatal.
        try:
            run_retention()
        except Exception as e:
            log_error("Worker", f"Unexpected error during retention purge: {e}")

        # Short sleep before checking again (60 seconds allows for responsive polling)
        time.sleep(60)

def _log(level: str, source: str, message: str, details: str):
    """``log_error`` with the argument order the background threads use."""
    log_error(source, message, details, level)


if __name__ == "__main__":
    mailer.start(_log)
    DiskSpaceMonitor(create_alert, _log).start()
    main_loop()
