"""SMTP access shared by the API and worker.

Process-agnostic like the rest of ``shared/``: callers pass in their database,
decryption and logging functions.
"""
import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr
from typing import List, Optional


def load_config(query, decrypt, log) -> dict:
    """Read the SMTP settings.

    ``decrypt`` turns the stored password into plain text; a value it rejects is
    used as it is, to support entries saved before passwords were encrypted.
    """
    rows = query("SELECT key, value FROM settings WHERE key LIKE 'smtp_%'").mappings().all()
    settings = {r["key"]: r["value"] for r in rows}

    # Robust port parsing: a corrupt setting must not crash email sending.
    try:
        port = int(settings.get("smtp_port", "587"))
    except (TypeError, ValueError):
        port = 587

    password = settings.get("smtp_password") or ""
    if password:
        try:
            password = decrypt(password)
        except Exception as e:
            log("debug", "Email", f"SMTP password decryption skipped (legacy plaintext or unavailable key): {e}", "")

    return {
        "enabled": str(settings.get("smtp_enabled") or "false").strip().lower() == "true",
        "host": settings.get("smtp_host") or "",
        "port": port,
        "username": settings.get("smtp_username") or "",
        "password": password,
        "use_tls": str(settings.get("smtp_use_tls") or "true").strip().lower() == "true",
        "from_email": settings.get("smtp_from_email") or "",
        "from_name": settings.get("smtp_from_name") or "Daygle Mail Archiver",
    }


def open_connection(config: dict):
    """Open an encrypted SMTP connection, logged in when credentials are set."""
    context = ssl.create_default_context()
    if config["use_tls"]:
        server = smtplib.SMTP(config["host"], config["port"], timeout=30)
    else:
        server = smtplib.SMTP_SSL(config["host"], config["port"], timeout=30, context=context)
    try:
        if config["use_tls"]:
            server.starttls(context=context)
        if config["username"] and config["password"]:
            server.login(config["username"], config["password"])
    except Exception:
        close_connection(server)
        raise
    return server


def close_connection(server) -> None:
    """Best-effort SMTP shutdown that never raises."""
    if server is None:
        return
    try:
        server.quit()
    except Exception:
        try:
            server.close()
        except Exception:
            pass


def build_message(
    config: dict,
    to_email: str,
    subject: str,
    body: str,
    html_body: Optional[str] = None,
    cc: Optional[List[str]] = None,
) -> MIMEMultipart:
    """Build a multipart email message for one recipient."""
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = formataddr((config["from_name"], config["from_email"]))
    msg["To"] = to_email
    if cc:
        msg["Cc"] = ", ".join(cc)

    # UTF-8 so non-ASCII text is encoded correctly
    msg.attach(MIMEText(body, "plain", "utf-8"))
    if html_body:
        msg.attach(MIMEText(html_body, "html", "utf-8"))
    return msg
