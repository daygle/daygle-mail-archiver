"""Email delivery of system alerts, shared by the API and worker."""
import html
from typing import List

from . import smtp

_HEADING_COLORS = {"error": "#dc3545", "warning": "#ffc107"}
_DEFAULT_HEADING_COLOR = "#17a2b8"


def get_recipients(query) -> List[str]:
    """Addresses of the enabled administrators who want email notifications."""
    rows = query("""
        SELECT DISTINCT u.email
        FROM users u
        JOIN user_roles ur ON ur.user_id = u.id
        JOIN role_permissions rp ON rp.role_id = ur.role_id
        JOIN permissions p ON p.id = rp.permission_id
        WHERE p.name = 'manage_global_settings'
        AND u.email IS NOT NULL
        AND u.email != ''
        AND u.enabled = TRUE
        AND u.email_notifications = TRUE
    """).mappings().all()
    return [row["email"] for row in rows]


def _html_body(alert_type: str, message: str) -> str:
    heading_color = _HEADING_COLORS.get(alert_type, _DEFAULT_HEADING_COLOR)
    escaped_type = html.escape(alert_type.upper())
    escaped_message = html.escape(message).replace("\n", "<br>")
    return f"""
    <html>
    <body>
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
            <h2 style="color: {heading_color}">
                {escaped_type} Alert
            </h2>
            <div style="background-color: #f8f9fa; padding: 20px; border-radius: 5px; margin: 20px 0;">
                {escaped_message}
            </div>
            <hr>
            <p style="color: #6c757d; font-size: 12px;">
                This is an automated alert from Daygle Mail Archiver.<br>
                Please do not reply to this email.
            </p>
        </div>
    </body>
    </html>
    """


def send(config: dict, alert_type: str, subject: str, message: str, recipients: List[str], log) -> bool:
    """Email every recipient over one connection; True if all of them were sent."""
    if not config["host"] or not config["from_email"]:
        log("error", "Email", "SMTP configuration incomplete - missing host or from_email", "")
        return False

    html_body = _html_body(alert_type, message)
    sent = 0
    server = None
    try:
        server = smtp.open_connection(config)
        for address in recipients:
            try:
                msg = smtp.build_message(config, address, subject, message, html_body)
                server.sendmail(config["from_email"], [address], msg.as_string())
                sent += 1
                log("info", "Email", f"Email sent successfully to {address}", f"Subject: {subject}")
            except Exception as e:
                log("error", "Email", f"Failed to send email to {address}: {e}", f"Subject: {subject}")
    except Exception as e:
        log("error", "Email", f"Failed to send alert email: {e}", f"Subject: {subject}")
        return False
    finally:
        smtp.close_connection(server)
    return sent == len(recipients)


def deliver(alert_ids: List[int], alert_type: str, title: str, message: str, *, query, execute, decrypt, log) -> None:
    """Email one message covering ``alert_ids`` to the administrators.

    Does nothing while SMTP is disabled. Never raises: problems are logged, and
    the alerts stay visible in the app with ``email_sent`` unset.
    """
    label = f"alert {alert_ids[0]}" if len(alert_ids) == 1 else f"{len(alert_ids)} alerts"
    try:
        config = smtp.load_config(query, decrypt, log)
        if not config["enabled"]:
            return

        recipients = get_recipients(query)
        if not recipients:
            log("warning", "Alert", f"No admin email addresses found for {label}", "")
            return

        if send(config, alert_type, f"Daygle Mail Archiver Alert: {title}", message, recipients, log):
            execute("UPDATE alerts SET email_sent = TRUE WHERE id = ANY(:ids)", {"ids": alert_ids})
            log("info", "Alert", f"Email sent for {label} to {len(recipients)} recipients", "")
        else:
            log("error", "Alert", f"Failed to send email for {label}", "")
    except Exception as e:
        log("error", "Alert", f"Error sending email for {label}: {e}", "")
