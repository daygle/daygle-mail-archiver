"""Permanent deletion of archived and quarantined emails, with statistics."""
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, List, Tuple

from shared import imap

from .crypto import decrypt_password
from .db import execute, query


@dataclass(frozen=True)
class EmailStore:
    """Where a kind of email is stored and how it is named in messages."""

    table: str
    source: str
    folder: str
    uid: str
    label: str
    deletion_type: str


ARCHIVE = EmailStore("emails", "source", "folder", "uid", "Email", "manual")
QUARANTINE = EmailStore(
    "quarantined_emails", "original_source", "original_folder", "original_uid",
    "Quarantined email", "quarantine",
)


def delete_from_db(store: EmailStore, ids: Iterable[int], *, from_mail_server: bool = False) -> int:
    """Delete rows by id, record the statistics and return how many existed."""
    ids = list(ids)
    if not ids:
        return 0
    deleted = len(query(f"DELETE FROM {store.table} WHERE id = ANY(:ids) RETURNING id", {"ids": ids}).all())
    if deleted:
        execute(
            """
            INSERT INTO deletion_stats (deletion_date, deletion_type, count, deleted_from_mail_server)
            VALUES (CURRENT_DATE, :type, :count, :from_mail_server)
            ON CONFLICT (deletion_date, deletion_type, deleted_from_mail_server)
            DO UPDATE SET count = deletion_stats.count + EXCLUDED.count
            """,
            {"type": store.deletion_type, "count": deleted, "from_mail_server": from_mail_server},
        )
    return deleted


def delete_from_mail_server_and_db(store: EmailStore, ids: Iterable[int]) -> Tuple[int, List[str]]:
    """Delete emails from their IMAP server and then from the database.

    An email whose server copy cannot exist or be addressed (imported mail,
    Gmail/O365, removed account) is deleted from the database only, with a note.
    When the server refuses a deletion the database record is kept. Returns
    ``(deleted_count, errors)``.
    """
    ids = list(dict.fromkeys(ids))
    if not ids:
        return 0, []
    rows = query(
        f"""
        SELECT stored.id, stored.{store.source} AS source, stored.{store.folder} AS folder,
               stored.{store.uid} AS uid, state.mailbox_key
        FROM {store.table} AS stored
        LEFT JOIN fetch_accounts AS account ON account.name = stored.{store.source}
        LEFT JOIN fetch_state AS state
               ON state.account_id = account.id AND state.folder = stored.{store.folder}
        WHERE stored.id = ANY(:ids)
        """,
        {"ids": ids},
    ).mappings().all()
    found = {row["id"] for row in rows}
    errors = [f"{store.label} {email_id} not found" for email_id in ids if email_id not in found]

    accounts = {}
    if rows:
        accounts = {
            account["name"]: account
            for account in query(
                """
                SELECT name, host, port, username, password_encrypted,
                       use_ssl, require_starttls, account_type
                FROM fetch_accounts
                WHERE name = ANY(:names)
                """,
                {"names": sorted({row["source"] for row in rows if row["source"]})},
            ).mappings().all()
        }

    db_only = []
    # The numbering each folder's UIDs belong to. It is read together with the
    # UIDs, so a sync that renumbers them meanwhile cannot make them look valid.
    keys = {(row["source"], row["folder"]): row["mailbox_key"] for row in rows}
    # account name -> folder -> {uid: email id}; one connection per account
    on_server = defaultdict(lambda: defaultdict(dict))
    for row in rows:
        reason = _no_server_copy_reason(row, accounts.get(row["source"]))
        if reason:
            db_only.append(row["id"])
            errors.append(f"{store.label} {row['id']}: {reason}; deleted from database only")
        else:
            on_server[row["source"]][row["folder"]][row["uid"]] = row["id"]

    deleted = delete_from_db(store, db_only)
    for name, folders in on_server.items():
        account_deleted, account_errors = _delete_from_account(store, accounts[name], folders, keys)
        deleted += account_deleted
        errors.extend(account_errors)
    return deleted, errors


def _no_server_copy_reason(row, account) -> str:
    if account is None:
        return f"fetch account '{row['source']}' no longer exists"
    account_type = account["account_type"] or "imap"
    if account_type != "imap":
        return f"mail server deletion not supported for {account_type} accounts"
    if row["uid"] is None:
        return "no original UID recorded"
    if row["uid"] <= 0:
        return "no mail server copy known (imported, or not found there any more)"
    return ""


def _delete_from_account(store: EmailStore, account, folders, keys) -> Tuple[int, List[str]]:
    deleted = 0
    errors = []

    def report(uids, error):
        errors.extend(f"{store.label} {email_id}: {error}" for email_id in uids.values())

    conn = None
    try:
        conn = imap.connect(
            account["host"],
            account["port"],
            account["username"],
            decrypt_password(account["password_encrypted"]),
            use_ssl=account["use_ssl"],
            require_starttls=account["require_starttls"],
        )
        for folder, uids in folders.items():
            try:
                imap.delete_messages(
                    conn, folder, uids, account=account, expected_key=keys[account["name"], folder],
                )
                deleted += delete_from_db(store, uids.values(), from_mail_server=True)
            except Exception as e:
                report(uids, e)
    except Exception as e:
        for uids in folders.values():
            report(uids, e)
    finally:
        imap.close(conn)
    return deleted, errors
