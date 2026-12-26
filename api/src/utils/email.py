"""
Email utility functions for user notifications and the SMTP connection test.

Alert emails are sent by ``shared/alert_email.py``.
"""
from datetime import datetime, timezone
from email.mime.text import MIMEText
from email.utils import formataddr
from typing import List, Optional

from shared import smtp

from .crypto import decrypt_password
from .db import query
from .logger import log
from .timezone import format_datetime


def get_smtp_config() -> dict:
    """Get the SMTP configuration from the database settings."""
    return smtp.load_config(query, decrypt_password, log)


def send_email(
    to_email: str,
    subject: str,
    body: str,
    html_body: Optional[str] = None,
    cc: Optional[List[str]] = None,
    bcc: Optional[List[str]] = None
) -> bool:
    """
    Send an email using the configured SMTP settings

    Args:
        to_email: Recipient email address
        subject: Email subject
        body: Plain text email body
        html_body: Optional HTML email body
        cc: Optional list of CC email addresses
        bcc: Optional list of BCC email addresses

    Returns:
        bool: True if email was sent successfully, False otherwise
    """
    config = get_smtp_config()

    if not config['enabled']:
        log("warning", "Email", "SMTP is not enabled, skipping email send", "")
        return False

    if not config['host'] or not config['from_email']:
        log("error", "Email", "SMTP configuration incomplete - missing host or from_email", "")
        return False

    server = None
    try:
        msg = smtp.build_message(config, to_email, subject, body, html_body, cc)

        server = smtp.open_connection(config)

        # Prepare recipients list
        recipients = [to_email]
        if cc:
            recipients.extend(cc)
        if bcc:
            recipients.extend(bcc)

        # Send email
        server.sendmail(config['from_email'], recipients, msg.as_string())

        log("info", "Email", f"Email sent successfully to {to_email}", f"Subject: {subject}")
        return True

    except Exception as e:
        log("error", "Email", f"Failed to send email to {to_email}: {str(e)}", f"Subject: {subject}")
        return False

    finally:
        smtp.close_connection(server)


def test_smtp_connection(recipient_email: str, user_id: int = None) -> tuple[bool, str]:
    """
    Test SMTP connection and send a test email to the specified recipient

    Args:
        recipient_email: Email address to send the test email to
        user_id: User ID for timezone/date formatting (optional)

    Returns:
        tuple: (success: bool, message: str)
    """
    config = get_smtp_config()

    if not config['enabled']:
        return False, "SMTP is not enabled"

    if not config['host']:
        return False, "SMTP host is not configured"

    if not config['from_email']:
        return False, "From email address is not configured"

    if not recipient_email:
        return False, "Recipient email address is required"

    server = None
    try:
        server = smtp.open_connection(config)

        # Send a test email
        # Format timestamp using user's preferences or global settings
        current_time = datetime.now(timezone.utc)
        formatted_time = format_datetime(current_time, user_id) if user_id else current_time.strftime('%Y-%m-%d %H:%M:%S UTC')
        
        test_subject = "Daygle Mail Archiver - SMTP Test"
        test_body = f"""This is a test email from Daygle Mail Archiver.

SMTP Configuration Test Details:
- Host: {config['host']}
- Port: {config['port']}
- From: {config['from_email']}
- To: {recipient_email}
- TLS: {'Yes' if config['use_tls'] else 'No'}
- Time: {formatted_time}

If you received this email, your SMTP configuration is working correctly.
"""

        msg = MIMEText(test_body, 'plain', 'utf-8')
        msg['Subject'] = test_subject
        msg['From'] = formataddr((config['from_name'], config['from_email']))
        msg['To'] = recipient_email

        server.sendmail(config['from_email'], recipient_email, msg.as_string())

        return True, f"SMTP connection successful - test email sent to {recipient_email}"

    except Exception as e:
        return False, f"SMTP test failed: {str(e)}"

    finally:
        smtp.close_connection(server)
