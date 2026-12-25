"""Tests for the IMAP helpers shared by the API and worker."""

import pytest

from shared import imap


class FakeConnection:
    """Records commands; ``capabilities`` is the server's CAPABILITY response."""

    def __init__(self, capabilities=b"IMAP4rev1 UIDPLUS", select_status="OK", store_status="OK"):
        self.capabilities = capabilities
        self.select_status = select_status
        self.store_status = store_status
        self.calls = []

    def capability(self):
        return "OK", [self.capabilities]

    def login(self, username, password):
        self.calls.append(("LOGIN", username, password))

    def authenticate(self, mechanism, response):
        self.calls.append((mechanism, response(b"")))

    def select(self, mailbox):
        self.calls.append(("SELECT", mailbox))
        return self.select_status, [b""]

    def uid(self, command, *args):
        self.calls.append((command, *args))
        return (self.store_status if command == "STORE" else "OK"), [b""]

    def expunge(self):
        self.calls.append(("FOLDER-EXPUNGE",))
        return "OK", [b""]


def test_sasl_plain_response_is_raw_bytes():
    """imaplib base64-encodes the response itself; encoding twice fails login."""
    conn = FakeConnection(b"IMAP4rev1 LOGINDISABLED AUTH=PLAIN")
    imap._authenticate(conn, "user", "pässword")
    assert conn.calls == [("PLAIN", b"\0user\0" + "pässword".encode())]


def test_login_is_preferred_when_available():
    conn = FakeConnection(b"IMAP4rev1 AUTH=PLAIN")
    imap._authenticate(conn, "user", "pw")
    assert conn.calls == [("LOGIN", "user", "pw")]


@pytest.mark.parametrize("use_ssl", [True, False])
def test_connections_verify_certificates_and_time_out(monkeypatch, use_ssl):
    seen = {}

    class Connection(FakeConnection):
        def __init__(self, host, port, ssl_context=None, timeout=None):
            super().__init__()
            seen.update(context=ssl_context, timeout=timeout)

        def starttls(self, ssl_context=None):
            seen["context"] = ssl_context

    monkeypatch.setattr(imap.imaplib, "IMAP4_SSL", Connection)
    monkeypatch.setattr(imap.imaplib, "IMAP4", Connection)

    imap.connect("mail.example.com", 993, "u", "p", use_ssl=use_ssl, require_starttls=not use_ssl)

    assert seen["context"].verify_mode == imap.ssl.CERT_REQUIRED
    assert seen["context"].check_hostname
    assert seen["timeout"]


def test_delete_messages_only_expunges_the_given_uids():
    conn = FakeConnection()
    imap.delete_messages(conn, "Sent Items", [3, 4])
    assert conn.calls == [
        ("SELECT", '"Sent Items"'),
        ("STORE", "3,4", "+FLAGS", r"(\Deleted)"),
        ("EXPUNGE", "3,4"),
    ]


@pytest.mark.parametrize("failure", [{"select_status": "NO"}, {"store_status": "NO"}])
def test_delete_messages_raises_when_the_server_refuses(failure):
    with pytest.raises(RuntimeError):
        imap.delete_messages(FakeConnection(**failure), "INBOX", [1])
