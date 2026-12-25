import functools
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from email.utils import getaddresses
from typing import Optional

import pytz
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse

from ..utils.db import query
from ..utils.logger import log
from ..utils.templates import templates
from ..utils.timezone import convert_utc_to_user_timezone, get_user_timezone, get_display_prefs
from ..utils.permissions import PermissionChecker, require_permission, PERMISSIONS
from ..utils.web import require_login

router = APIRouter()


def _local_bucket_expr(column: str, unit: str) -> str:
    """SQL that buckets a TIMESTAMPTZ column into periods of the user's timezone.

    ``AT TIME ZONE`` turns the instant into the user's wall-clock time (the
    timezone is the ``:tz`` bind parameter) before truncation. The result is
    already user-local, so chart labels must use it without further conversion.
    """
    return f"date_trunc('{unit}', {column} AT TIME ZONE :tz)::date"


_INVALID_PERIOD_MESSAGE = "start_date and end_date are required as YYYY-MM-DD, and start_date must not be after end_date"


class _InvalidPeriod(ValueError):
    """The requested date range is missing, malformed or reversed."""


@dataclass(frozen=True)
class _Period:
    """A range of whole days in the user's timezone."""

    first_day: date
    last_day: date
    timezone: str
    user_id: Optional[int]
    date_format: str

    def params(self, **extra) -> dict:
        """Bind parameters for ``>= :start_date AND < :end_date``."""
        zone = pytz.timezone(self.timezone)

        def midnight(day: date) -> datetime:
            return zone.localize(datetime(day.year, day.month, day.day))

        return {
            "start_date": midnight(self.first_day),
            "end_date": midnight(self.last_day + timedelta(days=1)),
            **extra,
        }

    def bucketed_params(self) -> dict:
        """``params()`` for queries that also use ``_local_bucket_expr``."""
        return self.params(tz=self.timezone)

    @property
    def bucket_unit(self) -> str:
        """Chart resolution that keeps the number of bars readable."""
        days = (self.last_day - self.first_day).days
        if days <= 7:
            return "day"
        return "week" if days <= 90 else "month"

    def bucket_label(self, start: date) -> str:
        if self.bucket_unit == "month":
            return start.strftime("%B %Y")
        label = start.strftime(self.date_format)
        if self.bucket_unit == "week":
            label += f" - {(start + timedelta(days=6)).strftime(self.date_format)}"
        return label


def _resolve_period(request: Request, start_date: Optional[str], end_date: Optional[str]) -> _Period:
    if not start_date or not end_date:
        raise _InvalidPeriod
    try:
        first_day = datetime.strptime(start_date, "%Y-%m-%d").date()
        last_day = datetime.strptime(end_date, "%Y-%m-%d").date()
    except ValueError:
        raise _InvalidPeriod from None
    if first_day > last_day:
        raise _InvalidPeriod

    try:
        user_id = int(request.session.get("user_id"))
    except (ValueError, TypeError):
        user_id = None
    timezone = get_user_timezone(user_id) or "UTC"
    if timezone not in pytz.all_timezones_set:
        timezone = "UTC"  # legacy value that neither pytz nor PostgreSQL knows
    return _Period(first_day, last_day, timezone, user_id, get_user_date_format(request, date_only=True))


def _report_endpoint(name: str, permission: str):
    """Wrap a report with the login, permission and error handling they all share."""

    def decorator(report):
        @functools.wraps(report)
        def endpoint(request: Request, *args, **kwargs):
            if not require_login(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            try:
                if not PermissionChecker(request).has_permission(permission):
                    return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
                return report(request, *args, **kwargs)
            except _InvalidPeriod:
                return JSONResponse({"error": _INVALID_PERIOD_MESSAGE}, status_code=400)
            except Exception as e:
                username = request.session.get("username", "unknown")
                log("error", "Reports", f"Failed to fetch {name} for user '{username}': {str(e)}", "")
                return JSONResponse({"error": "Failed to load data"}, status_code=500)

        return endpoint

    return decorator


def get_user_date_format(request: Request, date_only: bool = False) -> str:
    """Get the user's preferred date format, falling back to global setting.

    Delegates to the shared display-prefs resolution (get_display_prefs) so the
    whole API resolves date/time formats and timezone through one code path.
    """
    _, date_format, time_format = get_display_prefs(request.session.get("user_id"))
    if date_only:
        return date_format
    return f"{date_format} {time_format}"


@router.get("/reports", response_class=HTMLResponse)
def reports_page(request: Request, _=require_permission(PERMISSIONS["view_reports"])):
    """Reports page"""
    if not require_login(request):
        return RedirectResponse("/login", status_code=303)

    flash = request.session.pop("flash", None)
    # Provide list of fetch accounts for filtering reports
    try:
        accounts_rows = query("SELECT name FROM fetch_accounts ORDER BY name").mappings().all()
        accounts = [r["name"] for r in accounts_rows]
    except Exception:
        accounts = []

    return templates.TemplateResponse(
        "reports.html",
        {"request": request, "flash": flash, "accounts": accounts}
    )


@router.get("/api/reports/email-volume")
@_report_endpoint("email volume report", PERMISSIONS["view_reports"])
def email_volume_report(request: Request, start_date: str = None, end_date: str = None, account: str = None):
    """Get email volume report data"""
    period = _resolve_period(request, start_date, end_date)

    bucket = _local_bucket_expr("created_at", period.bucket_unit)

    # Build query with optional account filter
    query_str = f"""
        SELECT
            {bucket} as period_start,
            COUNT(*) as email_count,
            COUNT(CASE WHEN virus_detected THEN 1 END) as virus_count,
            COUNT(DISTINCT source) as sources_count
        FROM emails
        WHERE created_at >= :start_date AND created_at < :end_date
    """
    params = period.bucketed_params()
    if account:
        query_str += " AND source = :account"
        params["account"] = account

    query_str += f" GROUP BY {bucket} ORDER BY period_start"

    results = query(query_str, params).mappings().all()

    return {
        "labels": [period.bucket_label(row["period_start"]) for row in results],
        "email_counts": [int(row["email_count"] or 0) for row in results],
        "virus_counts": [int(row["virus_count"] or 0) for row in results],
        "sources_counts": [int(row["sources_count"] or 0) for row in results],
    }


@router.get("/api/reports/account-activity")
@_report_endpoint("account activity report", PERMISSIONS["view_reports"])
def account_activity_report(request: Request, start_date: str = None, end_date: str = None):
    """Get account activity report data"""
    period = _resolve_period(request, start_date, end_date)

    # Get account sync data
    results = query("""
        SELECT
            fa.name,
            fa.account_type,
            fa.enabled,
            fa.last_success,
            fa.last_error,
            CASE
                WHEN fa.last_heartbeat IS NOT NULL THEN EXTRACT(EPOCH FROM (NOW() - fa.last_heartbeat)) / 60
                ELSE NULL
            END as minutes_since_heartbeat,
            COUNT(e.id) as emails_synced_today
        FROM fetch_accounts fa
        LEFT JOIN emails e ON e.source = fa.name AND e.created_at >= CURRENT_DATE
        GROUP BY fa.id, fa.name, fa.account_type, fa.enabled, fa.last_success, fa.last_error, fa.last_heartbeat
        ORDER BY fa.name
    """).mappings().all()

    date_time_format = get_user_date_format(request)

    accounts = []
    for row in results:
        last_success = row["last_success"]
        # NULL means the account has never run (do NOT report it as 0 = online).
        minutes = row["minutes_since_heartbeat"]
        accounts.append({
            "name": row["name"],
            "type": row["account_type"],
            "enabled": bool(row["enabled"]),
            "last_success": (
                convert_utc_to_user_timezone(last_success, period.user_id, tz=period.timezone)
                .strftime(date_time_format)
                if last_success else None
            ),
            "last_error": row["last_error"],
            "minutes_since_heartbeat": None if minutes is None else round(float(minutes), 1),
            "emails_today": int(row["emails_synced_today"] or 0),
        })

    if not accounts:
        return {"accounts": [], "trend_labels": [], "trend_datasets": []}

    # Get sync trends over time
    trend_bucket = _local_bucket_expr("created_at", "day")
    trend_results = query(f"""
        SELECT
            {trend_bucket} as sync_date,
            source,
            COUNT(*) as email_count
        FROM emails
        WHERE created_at >= :start_date AND created_at < :end_date
        GROUP BY {trend_bucket}, source
        ORDER BY sync_date, source
    """, period.bucketed_params()).mappings().all()

    counts_by_source = defaultdict(dict)
    for row in trend_results:
        counts_by_source[row["source"]][row["sync_date"]] = int(row["email_count"] or 0)
    days = sorted({row["sync_date"] for row in trend_results})

    return {
        "accounts": accounts,
        "trend_labels": [day.strftime(period.date_format) for day in days],
        "trend_datasets": [
            {"label": source, "data": [counts.get(day, 0) for day in days]}
            for source, counts in sorted(counts_by_source.items())
        ],
    }


@router.get("/api/reports/system-health")
@_report_endpoint("system health report", PERMISSIONS["view_reports"])
def system_health_report(request: Request, start_date: str = None, end_date: str = None):
    """Get system health report data"""
    period = _resolve_period(request, start_date, end_date)

    # Database growth over time (simplified - would need historical data for accurate growth)
    db_size_results = query("""
        SELECT
            pg_size_pretty(pg_database_size(current_database())) as current_size,
            pg_database_size(current_database()) as current_size_bytes
    """).mappings().first()

    # Error trends (daily buckets in the user's timezone)
    error_bucket = _local_bucket_expr("timestamp", "day")
    error_results = query(f"""
        SELECT
            {error_bucket} as error_date,
            COUNT(*) as error_count
        FROM logs
        WHERE level = 'error' AND timestamp >= :start_date AND timestamp < :end_date
        GROUP BY {error_bucket}
        ORDER BY error_date
    """, period.bucketed_params()).mappings().all()

    # Worker status summary
    worker_results = query("""
        SELECT
            COUNT(*) as total_accounts,
            COUNT(CASE WHEN enabled THEN 1 END) as enabled_accounts,
            COUNT(CASE WHEN last_error IS NOT NULL THEN 1 END) as accounts_with_errors,
            AVG(EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) / 60) as avg_minutes_since_heartbeat
        FROM fetch_accounts
    """).mappings().first()

    return {
        "database_size": db_size_results["current_size"],
        "database_size_bytes": int(db_size_results["current_size_bytes"]),
        "error_labels": [row["error_date"].strftime(period.date_format) for row in error_results],
        "error_counts": [int(row["error_count"] or 0) for row in error_results],
        "worker_stats": {
            "total_accounts": int(worker_results["total_accounts"] or 0),
            "enabled_accounts": int(worker_results["enabled_accounts"] or 0),
            "accounts_with_errors": int(worker_results["accounts_with_errors"] or 0),
            "avg_minutes_since_heartbeat": round(float(worker_results["avg_minutes_since_heartbeat"] or 0), 1),
        },
    }


@router.get("/api/reports/av-stats")
@_report_endpoint("AV statistics report", PERMISSIONS["view_reports"])
def av_stats_report(request: Request, start_date: str = None, end_date: str = None, account: str = None):
    """Get anti-virus statistics report data"""
    period = _resolve_period(request, start_date, end_date)

    # Daily buckets in the user's timezone; the label is the bucket start.
    group_by = _local_bucket_expr("created_at", "day")

    # Get AV statistics
    query_str = f"""
        SELECT
            {group_by} as period_start,
            COUNT(CASE WHEN NOT virus_detected THEN 1 END) as clean_count,
            COUNT(CASE WHEN virus_detected THEN 1 END) as quarantined_count
        FROM emails
        WHERE created_at >= :start_date AND created_at < :end_date
    """
    params = period.bucketed_params()
    if account:
        query_str += " AND source = :account"
        params["account"] = account
    query_str += f" GROUP BY {group_by} ORDER BY period_start"

    av_results = query(query_str, params).mappings().all()

    # Rejected emails are never stored in the emails table (the worker refuses
    # them when clamav_action='reject'), so derive their counts from the worker's
    # log entries instead of hard-coding zero. The worker logs these with the
    # ACCOUNT NAME as the log source, which is what the account filter matches.
    rejected_bucket = _local_bucket_expr("timestamp", "day")
    rejected_query = f"""
        SELECT {rejected_bucket} as rejected_date, COUNT(*) as c
        FROM logs
        WHERE message LIKE '%rejected due to virus%'
          AND timestamp >= :start_date AND timestamp < :end_date
    """
    rejected_params = period.bucketed_params()
    if account:
        rejected_query += " AND source = :account"
        rejected_params["account"] = account
    rejected_query += f" GROUP BY {rejected_bucket}"

    rejected_rows = query(rejected_query, rejected_params).mappings().all()
    clean = {row["period_start"]: int(row["clean_count"] or 0) for row in av_results}
    quarantined = {row["period_start"]: int(row["quarantined_count"] or 0) for row in av_results}
    rejected = {row["rejected_date"]: int(row["c"] or 0) for row in rejected_rows}
    # Include days on which every email was rejected: nothing was archived then.
    days = sorted(clean.keys() | rejected.keys())

    return {
        "clean_emails": sum(clean.values()),
        "quarantined_emails": sum(quarantined.values()),
        "rejected_emails": sum(rejected.values()),
        "labels": [day.strftime(period.date_format) for day in days],
        "clean_counts": [clean.get(day, 0) for day in days],
        "quarantined_counts": [quarantined.get(day, 0) for day in days],
        "rejected_counts": [rejected.get(day, 0) for day in days],
    }


@router.get("/api/reports/storage-utilization")
@_report_endpoint("storage utilization report", PERMISSIONS["view_reports"])
def storage_utilization_report(request: Request, start_date: str = None, end_date: str = None, account: str = None):
    """Get storage utilization report data"""
    period = _resolve_period(request, start_date, end_date)

    bucket = _local_bucket_expr("created_at", period.bucket_unit)

    # Storage growth over time
    storage_query = f"""
        SELECT
            {bucket} as period_start,
            COUNT(*) as email_count,
            SUM(LENGTH(raw_email)) as total_size_bytes,
            AVG(LENGTH(raw_email)) as avg_size_bytes
        FROM emails
        WHERE created_at >= :start_date AND created_at < :end_date
    """
    params = period.bucketed_params()
    if account:
        storage_query += " AND source = :account"
        params["account"] = account
    storage_query += f" GROUP BY {bucket} ORDER BY period_start"

    storage_results = query(storage_query, params).mappings().all()

    # Overall statistics
    overall_query = """
        SELECT
            COUNT(*) as total_emails,
            SUM(LENGTH(raw_email)) as total_size_bytes,
            AVG(LENGTH(raw_email)) as avg_size_bytes,
            MAX(LENGTH(raw_email)) as max_size_bytes,
            COUNT(CASE WHEN compressed THEN 1 END) as compressed_count
        FROM emails
    """
    overall_params = {}
    if account:
        overall_query += " WHERE source = :account"
        overall_params["account"] = account

    overall_stats = query(overall_query, overall_params).mappings().first()

    # Largest emails
    largest_query = """
        SELECT
            id,
            subject,
            sender,
            recipients,
            LENGTH(raw_email) as size_bytes,
            created_at
        FROM emails
    """
    largest_params = {}
    if account:
        largest_query += " WHERE source = :account"
        largest_params["account"] = account
    largest_query += " ORDER BY LENGTH(raw_email) DESC NULLS LAST LIMIT 10"

    largest_emails = query(largest_query, largest_params).mappings().all()

    # Compression ratio (simplified - assumes original size would be ~1.5x compressed size)
    total_emails = int(overall_stats["total_emails"] or 0)
    compressed_emails = int(overall_stats["compressed_count"] or 0)
    compression_ratio = 0
    if total_emails > 0:
        # Estimate: compressed emails save ~30% space
        compression_ratio = round((compressed_emails / total_emails) * 30, 1)

    # Format largest emails
    def extract_email_addresses(value: str) -> str:
        if not value:
            return "Unknown"
        parsed = getaddresses([value])
        addresses = [addr for _name, addr in parsed if addr]
        return ", ".join(addresses) if addresses else value

    date_time_format = get_user_date_format(request)

    formatted_largest = []
    for email in largest_emails:
        size_mb = round(int(email["size_bytes"] or 0) / (1024 * 1024), 2)
        created_at = None
        if email["created_at"]:
            created_at = convert_utc_to_user_timezone(email["created_at"], period.user_id, tz=period.timezone).strftime(date_time_format)

        formatted_largest.append({
            "id": email["id"],
            "subject": email["subject"] or "(No Subject)",
            "sender": extract_email_addresses(email["sender"]),
            "receiver": extract_email_addresses(email["recipients"]),
            "size_mb": size_mb,
            "created_at": created_at
        })

    return {
        "total_emails": total_emails,
        "total_storage_mb": round(int(overall_stats["total_size_bytes"] or 0) / (1024 * 1024), 2),
        "avg_email_size_kb": round(float(overall_stats["avg_size_bytes"] or 0) / 1024, 2),
        "max_email_size_mb": round(int(overall_stats["max_size_bytes"] or 0) / (1024 * 1024), 2),
        "compression_ratio_percent": compression_ratio,
        "storage_labels": [period.bucket_label(row["period_start"]) for row in storage_results],
        "storage_sizes_mb": [round(int(row["total_size_bytes"] or 0) / (1024 * 1024), 2) for row in storage_results],
        "email_counts": [int(row["email_count"] or 0) for row in storage_results],
        "avg_sizes_kb": [round(float(row["avg_size_bytes"] or 0) / 1024, 2) for row in storage_results],
        "largest_emails": formatted_largest
    }


@router.get("/api/reports/retention-policy")
@_report_endpoint("retention policy report", PERMISSIONS["view_reports"])
def retention_policy_report(request: Request, start_date: str = None, end_date: str = None, account: str = None):
    """Get retention policy effectiveness report data"""
    period = _resolve_period(request, start_date, end_date)

    # Deletion statistics (retention policy is global, not per-account).
    # deletion_date is a plain DATE, so it needs no timezone conversion.
    deletion_results = query("""
        SELECT
            deletion_date,
            SUM(CASE WHEN deletion_type = 'manual' THEN count ELSE 0 END) as manual,
            SUM(CASE WHEN deletion_type = 'retention' THEN count ELSE 0 END) as retention,
            SUM(CASE WHEN deleted_from_mail_server THEN count ELSE 0 END) as server
        FROM deletion_stats
        WHERE deletion_date BETWEEN :first_day AND :last_day
        GROUP BY deletion_date
        ORDER BY deletion_date
    """, {"first_day": period.first_day, "last_day": period.last_day}).mappings().all()

    manual_deletions = [int(row["manual"] or 0) for row in deletion_results]
    retention_deletions = [int(row["retention"] or 0) for row in deletion_results]
    server_deletions = [int(row["server"] or 0) for row in deletion_results]

    # Current email age distribution
    age_query = """
        SELECT
            CASE
                WHEN created_at >= CURRENT_DATE - INTERVAL '30 days' THEN '0-30 days'
                WHEN created_at >= CURRENT_DATE - INTERVAL '90 days' THEN '31-90 days'
                WHEN created_at >= CURRENT_DATE - INTERVAL '180 days' THEN '91-180 days'
                WHEN created_at >= CURRENT_DATE - INTERVAL '365 days' THEN '181-365 days'
                ELSE '1+ years'
            END as age_range,
            COUNT(*) as email_count
        FROM emails
    """
    age_params = {}
    if account:
        age_query += " WHERE source = :account"
        age_params["account"] = account
    age_query += """
        GROUP BY
            CASE
                WHEN created_at >= CURRENT_DATE - INTERVAL '30 days' THEN '0-30 days'
                WHEN created_at >= CURRENT_DATE - INTERVAL '90 days' THEN '31-90 days'
                WHEN created_at >= CURRENT_DATE - INTERVAL '180 days' THEN '91-180 days'
                WHEN created_at >= CURRENT_DATE - INTERVAL '365 days' THEN '181-365 days'
                ELSE '1+ years'
            END
        ORDER BY MIN(created_at)
    """
    age_results = query(age_query, age_params).mappings().all()

    # Retention policy settings
    retention_settings = query("""
        SELECT key, value FROM settings
        WHERE key IN ('retention_value', 'retention_unit', 'retention_delete_from_mail_server')
    """).mappings().all()

    return {
        "deletion_labels": [row["deletion_date"].strftime(period.date_format) for row in deletion_results],
        "manual_deletions": manual_deletions,
        "retention_deletions": retention_deletions,
        "server_deletions": server_deletions,
        "total_manual_deletions": sum(manual_deletions),
        "total_retention_deletions": sum(retention_deletions),
        "total_server_deletions": sum(server_deletions),
        "age_distribution": [
            {"range": row["age_range"], "count": int(row["email_count"] or 0)} for row in age_results
        ],
        "retention_settings": {row["key"]: row["value"] for row in retention_settings},
    }


@router.get("/api/reports/system-performance")
@_report_endpoint("system performance report", PERMISSIONS["view_reports"])
def system_performance_report(request: Request, start_date: str = None, end_date: str = None):
    """Get system performance report data"""
    period = _resolve_period(request, start_date, end_date)

    # Worker performance metrics (daily buckets in the user's timezone)
    heartbeat_bucket = _local_bucket_expr("last_heartbeat", "day")
    worker_results = query(f"""
        SELECT
            {heartbeat_bucket} as heartbeat_date,
            COUNT(*) as total_workers,
            COUNT(CASE WHEN last_heartbeat >= NOW() - INTERVAL '5 minutes' THEN 1 END) as active_workers,
            AVG(EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) / 60) as avg_minutes_since_heartbeat
        FROM fetch_accounts
        WHERE enabled = TRUE
        AND last_heartbeat >= :start_date AND last_heartbeat < :end_date
        GROUP BY {heartbeat_bucket}
        ORDER BY heartbeat_date
    """, period.bucketed_params()).mappings().all()

    # Processing performance (emails processed per hour)
    processing_bucket = _local_bucket_expr("created_at", "day")
    processing_results = query(f"""
        SELECT
            {processing_bucket} as processing_date,
            COUNT(*) as emails_processed,
            EXTRACT(EPOCH FROM (MAX(created_at) - MIN(created_at))) / 3600 as processing_hours
        FROM emails
        WHERE created_at >= :start_date AND created_at < :end_date
        GROUP BY {processing_bucket}
        ORDER BY processing_date
    """, period.bucketed_params()).mappings().all()

    emails_per_hour = []
    for row in processing_results:
        hours = float(row["processing_hours"] or 1)  # a single email has no time span
        emails_per_hour.append(round(int(row["emails_processed"]) / max(hours, 0.01), 2))

    # Error rates (daily buckets in the user's timezone)
    error_bucket = _local_bucket_expr("timestamp", "day")
    error_results = query(f"""
        SELECT
            {error_bucket} as error_date,
            COUNT(*) as total_errors
        FROM logs
        WHERE level = 'error'
        AND timestamp >= :start_date AND timestamp < :end_date
        GROUP BY {error_bucket}
        ORDER BY error_date
    """, period.bucketed_params()).mappings().all()

    # Current system status
    current_workers = query("""
        SELECT
            COUNT(*) as total_enabled,
            COUNT(CASE WHEN last_heartbeat >= NOW() - INTERVAL '5 minutes' THEN 1 END) as currently_active
        FROM fetch_accounts
        WHERE enabled = TRUE
    """).mappings().first()

    return {
        "worker_labels": [row["heartbeat_date"].strftime(period.date_format) for row in worker_results],
        "active_workers": [int(row["active_workers"] or 0) for row in worker_results],
        "total_workers": [int(row["total_workers"] or 0) for row in worker_results],
        "avg_response_times": [round(float(row["avg_minutes_since_heartbeat"] or 0), 2) for row in worker_results],
        "processing_labels": [row["processing_date"].strftime(period.date_format) for row in processing_results],
        "emails_per_hour": emails_per_hour,
        "error_labels": [row["error_date"].strftime(period.date_format) for row in error_results],
        "error_counts": [int(row["total_errors"] or 0) for row in error_results],
        "current_total_workers": int(current_workers["total_enabled"] or 0),
        "current_active_workers": int(current_workers["currently_active"] or 0)
    }


@router.get("/api/reports/security-access")
@_report_endpoint("security access report", PERMISSIONS["view_security_reports"])
def security_access_report(request: Request, start_date: str = None, end_date: str = None):
    """Get security and access report data"""
    period = _resolve_period(request, start_date, end_date)
    datetime_format = get_user_date_format(request)

    # Authentication events (daily buckets in the user's timezone)
    auth_bucket = _local_bucket_expr("timestamp", "day")
    auth_results = query(f"""
        SELECT
            {auth_bucket} as event_date,
            COUNT(CASE WHEN message LIKE '%login successful%' THEN 1 END) as successful_logins,
            COUNT(CASE WHEN message LIKE '%login failed%' THEN 1 END) as failed_logins,
            COUNT(CASE WHEN source <> 'Auth' THEN 1 END) as password_changes
        FROM logs
        WHERE (
                source = 'Auth'
                -- Changed on the profile page, reset by email link, reset by an administrator
                OR (source = 'Security' AND message LIKE '%changed their password')
                OR (source = 'Security' AND message LIKE '%reset their password')
                OR (source = 'Users' AND message LIKE '%including password reset')
              )
          AND timestamp >= :start_date AND timestamp < :end_date
        GROUP BY {auth_bucket}
        ORDER BY event_date
    """, period.bucketed_params()).mappings().all()

    successful_logins = [int(row["successful_logins"] or 0) for row in auth_results]
    failed_logins = [int(row["failed_logins"] or 0) for row in auth_results]
    password_changes = [int(row["password_changes"] or 0) for row in auth_results]

    def local_time(value):
        if not value:
            return None
        return convert_utc_to_user_timezone(value, period.user_id, tz=period.timezone).strftime(datetime_format)

    # Recent security events (last 24 hours)
    recent_events = query("""
        SELECT
            timestamp,
            level,
            message,
            details
        FROM logs
        WHERE source = 'Auth'
          AND timestamp >= NOW() - INTERVAL '24 hours'
        ORDER BY timestamp DESC
        LIMIT 50
    """).mappings().all()

    # User activity summary
    user_activity = query("""
        SELECT
            u.username,
            u.last_login,
            COUNT(l.id) as recent_actions
        FROM users u
        LEFT JOIN logs l
          ON l.source = 'Auth'
         AND l.message LIKE '%' || u.username || '%'
         AND l.timestamp >= :start_date AND l.timestamp < :end_date
        GROUP BY u.id, u.username, u.last_login
        ORDER BY u.last_login DESC NULLS LAST
    """, period.params()).mappings().all()

    return {
        "auth_labels": [row["event_date"].strftime(period.date_format) for row in auth_results],
        "successful_logins": successful_logins,
        "failed_logins": failed_logins,
        "password_changes": password_changes,
        "total_successful_logins": sum(successful_logins),
        "total_failed_logins": sum(failed_logins),
        "total_password_changes": sum(password_changes),
        "recent_security_events": [
            {
                "timestamp": local_time(event["timestamp"]),
                "level": event["level"],
                "message": event["message"],
                "details": event["details"],
            }
            for event in recent_events
        ],
        "user_activity": [
            {
                "username": user["username"],
                "last_login": local_time(user["last_login"]),
                "recent_actions": int(user["recent_actions"] or 0),
            }
            for user in user_activity
        ],
    }


@router.get("/api/reports/data-quality")
@_report_endpoint("data quality report", PERMISSIONS["view_reports"])
def data_quality_report(request: Request, account: str = None):
    """Get data quality report data"""
    # Email completeness metrics
    completeness_query = """
        SELECT
            COUNT(*) as total_emails,
            COUNT(CASE WHEN subject IS NULL OR subject = '' THEN 1 END) as missing_subjects,
            COUNT(CASE WHEN sender IS NULL OR sender = '' THEN 1 END) as missing_senders,
            COUNT(CASE WHEN recipients IS NULL OR recipients = '' THEN 1 END) as missing_recipients,
            COUNT(CASE WHEN virus_scanned = FALSE THEN 1 END) as unscanned_emails,
            COUNT(CASE WHEN virus_detected = TRUE THEN 1 END) as virus_detected
        FROM emails
    """
    completeness_params = {}
    if account:
        completeness_query += " WHERE source = :account"
        completeness_params["account"] = account

    completeness_results = query(completeness_query, completeness_params).mappings().first()

    # Size distribution
    size_query = """
        SELECT
            COUNT(CASE WHEN LENGTH(raw_email) < 1024 THEN 1 END) as under_1kb,
            COUNT(CASE WHEN LENGTH(raw_email) >= 1024 AND LENGTH(raw_email) < 10240 THEN 1 END) as kb_1_10,
            COUNT(CASE WHEN LENGTH(raw_email) >= 10240 AND LENGTH(raw_email) < 102400 THEN 1 END) as kb_10_100,
            COUNT(CASE WHEN LENGTH(raw_email) >= 102400 AND LENGTH(raw_email) < 1048576 THEN 1 END) as kb_100_1024,
            COUNT(CASE WHEN LENGTH(raw_email) >= 1048576 THEN 1 END) as over_1mb
        FROM emails
    """
    size_params = {}
    if account:
        size_query += " WHERE source = :account"
        size_params["account"] = account

    size_results = query(size_query, size_params).mappings().first()

    # Duplicate detection (simplified - same subject, sender, date). Counts the
    # number of *extra* copies (dup_count - 1), so an email archived 3 times
    # contributes 2 potential duplicates rather than a single group.
    duplicate_query = """
        SELECT COALESCE(SUM(dup_count - 1), 0) as potential_duplicates
        FROM (
            SELECT subject, sender, DATE(created_at) as created_day, COUNT(*) as dup_count
            FROM emails
            WHERE subject IS NOT NULL AND sender IS NOT NULL
    """
    duplicate_params = {}
    if account:
        duplicate_query += " AND source = :account"
        duplicate_params["account"] = account
    duplicate_query += " GROUP BY subject, sender, created_day HAVING COUNT(*) > 1 ) duplicates"

    duplicate_results = query(duplicate_query, duplicate_params).mappings().first()

    # Processing issues
    issue_results = query("""
        SELECT
            COUNT(CASE WHEN level = 'error' THEN 1 END) as error_count,
            COUNT(CASE WHEN level = 'warning' THEN 1 END) as warning_count,
            COUNT(*) as total_logs
        FROM logs
        WHERE timestamp >= CURRENT_DATE - INTERVAL '7 days'
    """).mappings().first()

    # Calculate percentages
    total_emails = int(completeness_results["total_emails"] or 0)
    completeness_stats = {
        "total_emails": total_emails,
        "missing_subjects_percent": round((int(completeness_results["missing_subjects"] or 0) / max(total_emails, 1)) * 100, 2),
        "missing_senders_percent": round((int(completeness_results["missing_senders"] or 0) / max(total_emails, 1)) * 100, 2),
        "missing_recipients_percent": round((int(completeness_results["missing_recipients"] or 0) / max(total_emails, 1)) * 100, 2),
        "unscanned_percent": round((int(completeness_results["unscanned_emails"] or 0) / max(total_emails, 1)) * 100, 2),
        "virus_detected_percent": round((int(completeness_results["virus_detected"] or 0) / max(total_emails, 1)) * 100, 2)
    }

    size_distribution = {
        "under_1kb": int(size_results["under_1kb"] or 0),
        "kb_1_10": int(size_results["kb_1_10"] or 0),
        "kb_10_100": int(size_results["kb_10_100"] or 0),
        "kb_100_1024": int(size_results["kb_100_1024"] or 0),
        "over_1mb": int(size_results["over_1mb"] or 0)
    }

    processing_issues = {
        "error_count": int(issue_results["error_count"] or 0),
        "warning_count": int(issue_results["warning_count"] or 0),
        "total_logs": int(issue_results["total_logs"] or 0),
        "error_rate_percent": round((int(issue_results["error_count"] or 0) / max(int(issue_results["total_logs"] or 1), 1)) * 100, 2)
    }

    return {
        "completeness_stats": completeness_stats,
        "size_distribution": size_distribution,
        "potential_duplicates": int(duplicate_results["potential_duplicates"] or 0),
        "processing_issues": processing_issues
    }
