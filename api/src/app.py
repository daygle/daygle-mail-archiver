import asyncio
import logging
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import OperationalError
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.sessions import SessionMiddleware

from .routes import (
    alert_management, alerts, dashboard, emails, fetch_accounts, global_settings,
    info_pages, login, logs, oauth, profile, quarantine, reports, roles, users,
    worker_status,
)
from .routes.login import is_setup_complete
from .utils.config import get_config
from .utils.crypto import decrypt_password, encrypt_password
from .utils.db import query, execute
from .utils.logger import log
from .utils.permissions import PermissionChecker
from .utils.security_middleware import SecurityMiddleware
from .utils.templates import templates
from .utils.timezone import parse_email_date
from .utils.web import get_client_ip


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------
# Values published in this repository. Anyone could sign a session cookie for
# any user with them, so they are treated as if no secret was configured.
_PLACEHOLDER_PREFIXES = ("change-me", "change_me")


def _load_session_secret() -> str:
    secret = (get_config("SESSION_SECRET") or "").strip()
    if secret and not secret.lower().startswith(_PLACEHOLDER_PREFIXES):
        return secret
    logging.error(
        "SESSION_SECRET is not set (or still has its example value). Using a random secret: "
        "every user is logged out whenever the API restarts. Set SESSION_SECRET to fix this."
    )
    return secrets.token_urlsafe(48)


SESSION_SECRET = _load_session_secret()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    log("info", "System", "Daygle Mail Archiver API started", "")
    # The startup migrations run in threads and are not awaited, so startup
    # completes immediately; errors are logged inside each function. The
    # references keep the tasks from being garbage-collected while they run.
    background = [
        asyncio.create_task(asyncio.to_thread(_backfill_date_parsed)),
        asyncio.create_task(asyncio.to_thread(_migrate_oauth_client_secrets)),
    ]
    yield
    for task in background:
        task.cancel()
    log("info", "System", "Daygle Mail Archiver API shutting down", "")


app = FastAPI(
    title="Daygle Mail Archiver",
    description="Email archiving and management system",
    version="1.0.0",
    lifespan=lifespan,
)

# ---------------------------------------------------------
# CORS Middleware
# Origins are configurable via the ALLOWED_ORIGINS setting (env var or the
# [security] allowed_origins conf key) as a comma-separated list. When it is
# unset or "*", we fall back to the permissive default but keep
# allow_credentials disabled, since "*" + credentials is rejected by browsers
# and unsafe. When explicit origins are configured, credentials are enabled so
# authenticated cross-origin requests from those trusted origins work.
# ---------------------------------------------------------
_allowed_origins_raw = (get_config("ALLOWED_ORIGINS", "*") or "*").strip()
if _allowed_origins_raw in ("", "*"):
    cors_allow_origins = ["*"]
    cors_allow_credentials = False
else:
    cors_allow_origins = [o.strip() for o in _allowed_origins_raw.split(",") if o.strip()]
    cors_allow_credentials = True

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_allow_origins,
    allow_credentials=cors_allow_credentials,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------
# Session Middleware
# https_only marks the session cookie as Secure (only sent over HTTPS). Enable it
# in production behind TLS via SESSION_HTTPS_ONLY=true (env var or [security]
# session_https_only). Defaults to false so plain-HTTP/local deployments keep
# working unchanged.
# ---------------------------------------------------------
_session_https_only = (get_config("SESSION_HTTPS_ONLY", "false") or "false").strip().lower() in ("1", "true", "yes", "on")

# Added before SessionMiddleware so SessionMiddleware is the outer layer and
# the security middleware can read and update request.session.
app.add_middleware(SecurityMiddleware)

# ---------------------------------------------------------
# Security Headers Middleware
# ---------------------------------------------------------
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response

# ---------------------------------------------------------
# Setup Completion Middleware
# ---------------------------------------------------------
def _database_unavailable() -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={"error": "The database is currently unavailable. Please try again later."},
    )


@app.middleware("http")
async def check_setup_completion(request: Request, call_next):
    skip_paths = ("/setup", "/login", "/health", "/static", "/403", "/about", "/help")
    if not request.url.path.startswith(skip_paths):
        try:
            setup_complete = await run_in_threadpool(is_setup_complete)
        except Exception as e:
            logging.error(f"Could not check whether setup is complete: {e}")
            return _database_unavailable()
        if not setup_complete:
            return RedirectResponse("/setup", status_code=303)

    return await call_next(request)

# ---------------------------------------------------------
# Last Seen + IP Tracking Middleware
# ---------------------------------------------------------
# Short-TTL cache for the auto-logout setting so the per-request middleware
# does not issue an extra settings query on every authenticated request.
_auto_logout_cache = {"minutes": None, "expires_at": 0.0}
_AUTO_LOGOUT_CACHE_TTL = 30.0
_PERMISSIONS_REFRESH_INTERVAL = 60.0
_OAUTH_SECRET_MIGRATION_BATCH = 500


def _get_auto_logout_minutes():
    now = time.monotonic()
    if now < _auto_logout_cache["expires_at"]:
        return _auto_logout_cache["minutes"]
    setting = query("SELECT value FROM settings WHERE key = 'auto_logout_minutes'").mappings().first()
    minutes = None
    if setting:
        try:
            minutes = int(setting["value"])
        except (TypeError, ValueError):
            minutes = None
    _auto_logout_cache["minutes"] = minutes
    _auto_logout_cache["expires_at"] = now + _AUTO_LOGOUT_CACHE_TTL
    return minutes


def _refresh_session_permissions(request: Request) -> None:
    """Periodically reload the permission snapshot kept in the session.

    Role changes then apply to navigation without requiring a new login. The
    snapshot is only overwritten after a successful load, and retries after a
    failure are throttled too.
    """
    now = time.time()
    if now - (request.session.get("_permissions_refreshed_at") or 0) <= _PERMISSIONS_REFRESH_INTERVAL:
        return
    checker = PermissionChecker(request)
    permissions = checker.get_user_permissions()
    if checker._permissions_cache is not None:
        request.session["permissions"] = permissions
    request.session["_permissions_refreshed_at"] = now


def _track_activity(request: Request) -> bool:
    """Record the user's activity; return False when the session has expired."""
    user_id = request.session["user_id"]
    minutes = _get_auto_logout_minutes()
    if minutes and minutes > 0:
        user = query("SELECT last_seen FROM users WHERE id = :id", {"id": user_id}).mappings().first()
        last_seen = user["last_seen"] if user else None
        if last_seen and datetime.now(timezone.utc) - last_seen > timedelta(minutes=minutes):
            username = request.session.get("username", "unknown")
            log("info", "Security", f"Auto-logout due to inactivity for user {username}")
            return False

    execute(
        "UPDATE users SET last_seen = NOW(), last_login_ip = :ip WHERE id = :uid",
        {"uid": user_id, "ip": get_client_ip(request)},
    )
    return True


@app.middleware("http")
async def update_last_seen(request: Request, call_next):
    skip_paths = ("/login", "/setup", "/logout", "/static")
    if request.session.get("user_id") and not request.url.path.startswith(skip_paths):
        # Checked before the request is handled, so an expired session cannot
        # perform one last action.
        try:
            active = await run_in_threadpool(_track_activity, request)
        except Exception as e:
            logging.error(f"Failed to update last_seen or auto-logout: {e}")
            active = True
        if not active:
            request.session.clear()
            return RedirectResponse("/login", status_code=303)
        await run_in_threadpool(_refresh_session_permissions, request)

    return await call_next(request)


# Register SessionMiddleware after the decorator-based middleware so session
# data is loaded before update_last_seen reads it.
app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    max_age=86400,  # 24 hours
    same_site="lax",
    https_only=_session_https_only,
)

# ---------------------------------------------------------
# Global Exception Handlers
# ---------------------------------------------------------
@app.exception_handler(500)
async def internal_error_handler(request: Request, exc: Exception):
    log("error", "System", f"Internal server error: {str(exc)}", "")
    return JSONResponse(
        status_code=500,
        content={"error": "Internal server error. Please try again later."}
    )

@app.exception_handler(OperationalError)
async def database_error_handler(request: Request, exc: OperationalError):
    logging.error(f"Database error while handling {request.url.path}: {exc}")
    return _database_unavailable()

@app.exception_handler(404)
async def not_found_handler(request: Request, exc: Exception):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=404, content={"error": "Endpoint not found"})
    return RedirectResponse("/login", status_code=303)

# ---------------------------------------------------------
# Static Files
# ---------------------------------------------------------
BASE_DIR = Path(__file__).parent
# Prefer absolute (resolved) paths so StaticFiles always receives an absolute directory
if (BASE_DIR / "static").exists():
    static_dir = (BASE_DIR / "static").resolve()
else:
    static_dir = (BASE_DIR.parent / "static").resolve()

app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


# ---------------------------------------------------------
# Routers
# ---------------------------------------------------------
app.include_router(login.router)
app.include_router(dashboard.router)
app.include_router(emails.router)
app.include_router(fetch_accounts.router)
app.include_router(worker_status.router)
app.include_router(oauth.router)
app.include_router(users.router)
app.include_router(roles.router)
app.include_router(profile.router)
app.include_router(logs.router)
app.include_router(reports.router)
app.include_router(alerts.router)
app.include_router(global_settings.router)
app.include_router(alert_management.router)
app.include_router(info_pages.router)
app.include_router(quarantine.router)

# ---------------------------------------------------------
# Root + Utility Endpoints
# ---------------------------------------------------------
@app.get("/")
def root(request: Request):
    if not is_setup_complete():
        return RedirectResponse("/setup", status_code=303)
    # If the visitor is authenticated send them to the dashboard, otherwise show the login page
    if request.session.get("username"):
        return RedirectResponse("/dashboard", status_code=303)
    return RedirectResponse("/login", status_code=303)

@app.get("/403")
def forbidden(request: Request):
    return templates.TemplateResponse("403.html", {"request": request})

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "daygle-mail-archiver",
        "version": "1.0.0"
    }

# ---------------------------------------------------------
# Backfill date_parsed for rows where it is NULL but the raw date header is present.
# This is a one-time migration for deployments that existed before the date_parsed
# column was introduced. Without this, date-range filtering falls back to created_at
# (the archival timestamp) instead of the email's actual date, causing the filter
# to return zero results when the user selects a date range.
# ---------------------------------------------------------
_BACKFILL_BATCH = 500


def _iter_batches(sql: str, batch_size: int):
    """Yield batches of rows from ``sql``, paging on ``id > :last_id``.

    Unlike OFFSET this never skips rows when processing a batch removes them
    from the result set.
    """
    last_id = 0
    while True:
        rows = query(sql, {"last_id": last_id, "batch": batch_size}).mappings().all()
        if rows:
            yield rows
            last_id = rows[-1]["id"]
        if len(rows) < batch_size:
            return


def _backfill_date_parsed():
    """Populate date_parsed for emails/quarantined_emails where it is still NULL."""
    for table in ("emails", "quarantined_emails"):
        try:
            updated = 0
            for rows in _iter_batches(
                f"SELECT id, date FROM {table}"
                " WHERE date_parsed IS NULL AND date IS NOT NULL AND id > :last_id"
                " ORDER BY id LIMIT :batch",
                _BACKFILL_BATCH,
            ):
                for row in rows:
                    parsed = parse_email_date(row["date"])
                    if parsed is not None:
                        execute(
                            f"UPDATE {table} SET date_parsed = :dp WHERE id = :id AND date_parsed IS NULL",
                            {"dp": parsed, "id": row["id"]},
                        )
                        updated += 1
            if updated:
                log("info", "System", f"Backfilled date_parsed for {updated} row(s) in {table}", "")
        except Exception as exc:
            logging.warning(f"date_parsed backfill failed for {table}: {exc}")


def _migrate_oauth_client_secrets():
    """Encrypt legacy plaintext fetch_accounts.oauth_client_secret values.

    Rows that already decrypt with IMAP_PASSWORD_KEY are skipped, so this is
    safe to run on every startup. Values that look like Fernet tokens but do
    not decrypt (for example after a key change) are left untouched so they
    are not encrypted a second time.
    """
    migrated = 0
    try:
        for rows in _iter_batches(
            "SELECT id, oauth_client_secret FROM fetch_accounts"
            " WHERE oauth_client_secret IS NOT NULL AND oauth_client_secret <> '' AND id > :last_id"
            " ORDER BY id LIMIT :batch",
            _OAUTH_SECRET_MIGRATION_BATCH,
        ):
            migrated += sum(_encrypt_legacy_secret(row["id"], row["oauth_client_secret"]) for row in rows)
    except Exception as exc:
        logging.warning(f"oauth_client_secret migration: could not query fetch_accounts: {exc}")

    if migrated:
        log("info", "System", f"Encrypted {migrated} legacy OAuth client secret row(s)", "")


def _encrypt_legacy_secret(account_id: int, value: str) -> bool:
    """Encrypt one stored secret if it is plaintext; return whether it changed."""
    try:
        decrypt_password(value)
        return False  # already encrypted with the current key
    except Exception:
        pass

    if value.startswith("gAAAAA"):
        logging.warning(
            f"oauth_client_secret migration: skipping row id={account_id} "
            "because it looks encrypted but cannot be decrypted with IMAP_PASSWORD_KEY"
        )
        return False

    try:
        execute(
            "UPDATE fetch_accounts SET oauth_client_secret = :encrypted"
            " WHERE id = :id AND oauth_client_secret = :old",
            {"encrypted": encrypt_password(value), "id": account_id, "old": value},
        )
        return True
    except Exception as exc:
        logging.warning(f"oauth_client_secret migration: could not encrypt row id={account_id}: {exc}")
        return False
