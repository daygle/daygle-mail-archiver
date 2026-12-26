"""Remember which mailbox the stored IMAP UIDs belong to.

A UID only identifies a message within one numbering of one folder. The numbers
start again when a server renumbers a folder (it then reports a new UIDVALIDITY)
or when an account is pointed at another server or user. Resuming from the old
UID would then skip new mail, and a new message could overwrite an archived one
that has the same number.

So the numbering is saved with the sync position. When it changes, the archived
messages give up their UIDs and the folder is read again from the start; copies
that are already archived are recognised by their content and get their new UID.
"""
from typing import NamedTuple, Optional

from sqlalchemy import text

from db import execute, query, transaction

from shared import imap


class SyncPosition(NamedTuple):
    """Where to resume a folder, and whether it has to be read again."""

    last_uid: int
    restarted: bool = False


def sync_position(conn, account, folder: str) -> SyncPosition:
    """Return where to resume the currently selected folder of an account."""
    row = query(
        "SELECT last_uid, mailbox_key FROM fetch_state WHERE account_id = :id AND folder = :folder",
        {"id": account["id"], "folder": folder},
    ).mappings().first()
    last_uid = int(row["last_uid"] or 0) if row else 0
    known_key = row["mailbox_key"] if row else None

    key = imap.mailbox_key(conn, account)
    if key is None or key == known_key:
        return SyncPosition(last_uid)

    if known_key is None and last_uid > 0:
        # Synced before the numbering was recorded. New UIDs are always above
        # the ones already used, so a lower next UID proves a new numbering.
        next_uid = imap.selected_folder_number(conn, "UIDNEXT")
        if not next_uid or next_uid > last_uid:
            _save_key(execute, account["id"], folder, key)
            return SyncPosition(last_uid)

    released = _start_over(account, folder, key)
    return SyncPosition(0, restarted=last_uid > 0 or released > 0)


def _save_key(run, account_id: int, folder: str, key: str) -> None:
    run(
        """
        INSERT INTO fetch_state (account_id, folder, mailbox_key)
        VALUES (:id, :folder, :key)
        ON CONFLICT (account_id, folder) DO UPDATE SET mailbox_key = EXCLUDED.mailbox_key
        """,
        {"id": account_id, "folder": folder, "key": key},
    )


def _start_over(account, folder: str, key: str) -> int:
    """Release the folder's UIDs and reset its position, all or nothing.

    Released messages get unused negative UIDs, like imported ones: they have no
    known copy on the mail server. Returns how many were released.
    """
    where = {"source": account["name"], "folder": folder}
    released = 0
    with transaction() as conn:
        def run(sql, params):
            return conn.execute(text(sql), params)

        for table, source, folder_column, uid in (
            ("emails", "source", "folder", "uid"),
            ("quarantined_emails", "original_source", "original_folder", "original_uid"),
        ):
            lowest = run(
                """
                SELECT COALESCE(MIN(uid), 0) FROM (
                    SELECT uid FROM emails
                    WHERE source = :source AND folder = :folder AND uid < 0
                    UNION ALL
                    SELECT original_uid FROM quarantined_emails
                    WHERE original_source = :source AND original_folder = :folder AND original_uid < 0
                ) AS used
                """,
                where,
            ).scalar()
            released += run(
                f"""
                UPDATE {table}
                SET {uid} = CAST(:lowest - numbered.position AS INTEGER)
                FROM (
                    SELECT id AS message_id, ROW_NUMBER() OVER (ORDER BY id) AS position
                    FROM {table}
                    WHERE {source} = :source AND {folder_column} = :folder AND {uid} > 0
                ) AS numbered
                WHERE {table}.id = numbered.message_id
                """,
                {**where, "lowest": lowest},
            ).rowcount
        _save_key(run, account["id"], folder, key)
        run(
            "UPDATE fetch_state SET last_uid = 0 WHERE account_id = :id AND folder = :folder",
            {"id": account["id"], "folder": folder},
        )
    return released


def adopt_archived_copy(source: str, folder: str, uid: int, signature: str) -> Optional[bool]:
    """Give an identical archived message without a server copy this UID.

    Returns None when there is no such message, else whether it needs no virus
    scan: it was scanned before, or it is in quarantine.
    """
    params = {"source": source, "folder": folder, "uid": uid, "signature": signature}
    adopted = query(
        """
        UPDATE emails SET uid = :uid
        WHERE id = (
            SELECT id FROM emails
            WHERE source = :source AND folder = :folder AND uid < 0
              AND signature = :signature AND raw_email IS NOT NULL
            ORDER BY uid DESC LIMIT 1
        )
        AND NOT EXISTS (
            SELECT 1 FROM emails WHERE source = :source AND folder = :folder AND uid = :uid
        )
        RETURNING virus_scanned
        """,
        params,
    ).mappings().first()
    if adopted:
        return bool(adopted["virus_scanned"])

    quarantined = query(
        """
        UPDATE quarantined_emails SET original_uid = :uid
        WHERE id = (
            SELECT id FROM quarantined_emails
            WHERE original_source = :source AND original_folder = :folder AND original_uid < 0
              AND signature = :signature AND raw_email IS NOT NULL
            ORDER BY original_uid DESC LIMIT 1
        )
        AND NOT EXISTS (
            SELECT 1 FROM quarantined_emails
            WHERE original_source = :source AND original_folder = :folder AND original_uid = :uid
        )
        RETURNING id
        """,
        params,
    ).mappings().first()
    return True if quarantined else None
