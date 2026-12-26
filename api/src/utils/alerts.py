"""
Alert system for managing system notifications and email alerts
"""
from typing import List, Optional

from shared import alert_email

from .crypto import decrypt_password
from .db import query, execute
from .logger import log


def create_alert(
    alert_type: str,
    title: str,
    message: str,
    details: Optional[str] = None,
    *,
    send_email: bool = True,
    trigger_key: Optional[str] = None
) -> int:
    """
    Create a new alert

    Args:
        alert_type: Type of alert ('error', 'warning', 'info', 'success') - can be overridden by trigger_key
        title: Alert title
        message: Alert message
        details: Optional detailed information
        send_email: Whether to send email notification
        trigger_key: Optional trigger key to check if alert should be created and get severity from

    Returns:
        int: Alert ID
    """
    if alert_type not in ['error', 'warning', 'info', 'success']:
        raise ValueError("Invalid alert type")

    # If trigger_key is provided, look up the configured alert_type and check if enabled
    actual_alert_type = alert_type
    if trigger_key:
        try:
            result = query("SELECT alert_type, enabled FROM alert_triggers WHERE trigger_key = :key", {"key": trigger_key}).mappings().first()
            if result:
                if not result["enabled"]:
                    # Trigger is disabled, don't create alert
                    log("info", "Alert", f"Alert trigger '{trigger_key}' is disabled, skipping alert creation", "")
                    return 0
                # Use the configured alert_type from the database
                actual_alert_type = result["alert_type"]
        except Exception as e:
            log("error", "Alert", f"Failed to check alert trigger settings for '{trigger_key}': {str(e)}", "")
            # If we can't check the trigger, use the provided alert_type

    try:
        result = execute("""
            INSERT INTO alerts (alert_type, title, message, details)
            VALUES (:alert_type, :title, :message, :details)
            RETURNING id
        """, {
            "alert_type": actual_alert_type,
            "title": title,
            "message": message,
            "details": details
        })

        alert_id = result.fetchone()[0]

        log(actual_alert_type, "Alert", f"Alert created: {title}", f"ID: {alert_id}")

        if send_email:
            _send_alert_email(alert_id, actual_alert_type, title, message)

        return alert_id

    except Exception as e:
        log("error", "Alert", f"Failed to create alert '{title}': {str(e)}", "")
        raise


def get_alerts(
    limit: int = 50,
    offset: int = 0,
    alert_type: Optional[str] = None,
    acknowledged: Optional[bool] = None,
    include_details: bool = False
) -> List[dict]:
    """
    Get alerts with optional filtering

    Args:
        limit: Maximum number of alerts to return
        offset: Number of alerts to skip
        alert_type: Filter by alert type
        acknowledged: Filter by acknowledged status
        include_details: Whether to include details field

    Returns:
        List of alert dictionaries
    """
    where_conditions = []
    params = {"limit": limit, "offset": offset}

    if alert_type:
        where_conditions.append("alert_type = :alert_type")
        params["alert_type"] = alert_type

    if acknowledged is not None:
        where_conditions.append("acknowledged = :acknowledged")
        params["acknowledged"] = acknowledged

    where_clause = ""
    if where_conditions:
        where_clause = "WHERE " + " AND ".join(where_conditions)

    details_field = ", details" if include_details else ""

    results = query(f"""
        SELECT id, alert_type, title, message{details_field}, acknowledged,
               email_sent, created_at, acknowledged_at, acknowledged_by
        FROM alerts
        {where_clause}
        ORDER BY created_at DESC
        LIMIT :limit OFFSET :offset
    """, params).mappings().all()

    return [dict(row) for row in results]


def acknowledge_all_alerts(user_id: int) -> int:
    """
    Mark all unacknowledged alerts as acknowledged.

    Args:
        user_id: ID of the user acknowledging the alerts

    Returns:
        int: Number of alerts acknowledged
    """
    return execute("""
        UPDATE alerts
        SET acknowledged = TRUE, acknowledged_at = NOW(), acknowledged_by = :user_id
        WHERE acknowledged = FALSE
    """, {"user_id": user_id}).rowcount


def acknowledge_alert(alert_id: int, user_id: int) -> bool:
    """
    Mark an alert as acknowledged

    Args:
        alert_id: ID of the alert to acknowledge
        user_id: ID of the user acknowledging the alert

    Returns:
        bool: False if it does not exist or was already acknowledged
    """
    result = execute("""
        UPDATE alerts
        SET acknowledged = TRUE, acknowledged_at = NOW(), acknowledged_by = :user_id
        WHERE id = :alert_id AND acknowledged = FALSE
    """, {"alert_id": alert_id, "user_id": user_id})
    return result.rowcount > 0


def get_unacknowledged_count() -> int:
    """
    Get count of unacknowledged alerts

    Returns:
        int: Number of unacknowledged alerts
    """
    try:
        result = query("SELECT COUNT(*) as count FROM alerts WHERE acknowledged = FALSE").mappings().first()
        return result["count"] if result else 0
    except Exception as e:
        log("error", "Alert", f"Failed to get unacknowledged count: {str(e)}", "")
        return 0


def _send_alert_email(alert_id: int, alert_type: str, title: str, message: str) -> None:
    """Email an alert to the administrators; failures are logged, not raised."""
    alert_email.deliver(
        [alert_id], alert_type, title, message,
        query=query, execute=execute, decrypt=decrypt_password, log=log,
    )
