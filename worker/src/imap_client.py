"""IMAP connection handling for the worker."""
import imaplib
import logging
from typing import Optional

from shared import imap

logger = logging.getLogger(__name__)


class ImapConnection:
    """Context manager yielding an authenticated ``imaplib`` connection."""

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        use_ssl: bool,
        require_starttls: bool,
    ):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.use_ssl = use_ssl
        self.require_starttls = require_starttls
        self.conn: Optional[imaplib.IMAP4] = None

    @classmethod
    def for_account(cls, account, password: str) -> "ImapConnection":
        """Build a connection from a ``fetch_accounts`` row."""
        return cls(
            host=account["host"],
            port=account["port"],
            username=account["username"],
            password=password,
            use_ssl=account["use_ssl"],
            require_starttls=account["require_starttls"],
        )

    def __enter__(self) -> imaplib.IMAP4:
        try:
            self.conn = imap.connect(
                self.host,
                self.port,
                self.username,
                self.password,
                use_ssl=self.use_ssl,
                require_starttls=self.require_starttls,
            )
        except Exception as e:
            logger.error("Failed to connect to IMAP server %s:%s: %s", self.host, self.port, e)
            raise
        return self.conn

    def __exit__(self, *_exc_info):
        imap.close(self.conn)
        self.conn = None
