import asyncio
import time
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse, JSONResponse
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.cors import CORSMiddleware
import logging

from .routes import (
    emails, fetch_accounts, global_settings, login, users, profile, logs,
    dashboard, worker_status, oauth, donate, help, about, reports, alerts,
    alert_management, quarantine, roles
)
from .utils.logger import log
from .utils.config import get_config
from .utils.db import query, execute
from .utils.security_middleware import SecurityMiddleware

# ---------------------------------------------------------
# Helper: Extract client IP safely (proxy-aware)
# ---------------------------------------------------------
def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------
SESSION_SECRET = get_config("SESSION_SECRET", "change-me")
if SESSION_SECRET == "change-me":
    logging.error("⚠️  SESSION_SECRET is set to default value. Please set a secure secret in production!")

app = FastAPI(
    title="Daygle Mail Archiver",
    description="Email archiving and management system",
    version="1.0.0"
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
@app.middleware("http")
async def check_setup_completion(request: Request, call_next):
    skip_paths = ["/setup", "/login", "/health", "/static", "/403", "/about", "/help"]
    if any(request.url.path.startswith(path) for path in skip_paths):
        return await call_next(request)

    from .routes.login import is_setup_complete
    if not is_setup_complete():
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


@app.middleware("http")
async def update_last_seen(request: Request, call_next):
    # Periodically refresh the session permission snapshot so role changes
    # apply to navigation without requiring a new login. Only overwrite on a
    # successful database load, and throttle retries after a failure.
    if "session" in request.scope:
        user_id = request.session.get("user_id")
        if user_id:
            now_ts = time.time()
            last_refresh = request.session.get("_permissions_refreshed_at") or 0
            if now_ts - last_refresh > _PERMISSIONS_REFRESH_INTERVAL:
                try:
                    from .utils.permissions import PermissionChecker
                    checker = PermissionChecker(request)
                    perms = checker.get_user_permissions()
                    if checker._permissions_cache is not None:
                        request.session["permissions"] = perms
                except Exception as e:
                    logging.debug(f"Permission refresh skipped: {e}")
                request.session["_permissions_refreshed_at"] = now_ts

    response = await call_next(request)

    if "session" not in request.scope:
        return response

    user_id = request.session.get("user_id")
    if not user_id:
        return response

    try:
        # Skip auto-logout checks for authentication/setup endpoints
        skip_paths = ["/login", "/setup", "/logout", "/static"]
        if any(request.url.path.startswith(p) for p in skip_paths):
            return response

        # Auto-logout check
        minutes = _get_auto_logout_minutes()

        if minutes and minutes > 0:
            user = query("SELECT last_seen FROM users WHERE id = :id", {"id": user_id}).mappings().first()
            last_seen = user.get("last_seen") if user else None
            try:
                from datetime import datetime, timedelta
                import pytz
                now = datetime.now(pytz.UTC)
                if last_seen and (now - last_seen) > timedelta(minutes=minutes):
                    username = request.session.get("username", "unknown")
                    log("info", "Security", f"Auto-logout due to inactivity for user {username}")
                    request.session.clear()
                    return RedirectResponse("/login", status_code=303)
            except Exception as e:
                logging.debug(f"Error evaluating auto-logout: {e}")

        # Update last_seen + IP
        ip = get_client_ip(request)
        execute(
            """
            UPDATE users
            SET last_seen = NOW(),
                last_login_ip = :ip
            WHERE id = :uid
            """,
            {"uid": user_id, "ip": ip}
        )

    except Exception as e:
        logging.error(f"Failed to update last_seen or auto-logout: {e}")

    return response


# Register SessionMiddleware after the decorator-based middleware so session
# data is loaded before update_last_seen runs its permission refresh.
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
app.include_router(donate.router)
app.include_router(help.router)
app.include_router(about.router)
app.include_router(quarantine.router)

# ---------------------------------------------------------
# Root + Utility Endpoints
# ---------------------------------------------------------
@app.get("/")
def root(request: Request):
    from .routes.login import is_setup_complete
    if not is_setup_complete():
        return RedirectResponse("/setup", status_code=303)
    # If the visitor is authenticated send them to the dashboard, otherwise show the login page
    if request.session.get("username"):
        return RedirectResponse("/dashboard", status_code=303)
    return RedirectResponse("/login", status_code=303)

@app.get("/403")
def forbidden(request: Request):
    from .utils.templates import templates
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
def _backfill_date_parsed():
    """Populate date_parsed for emails/quarantined_emails where it is still NULL."""
    from email.utils import parsedate_to_datetime as _parsedate

    _BATCH = 500  # rows per query to keep memory usage bounded

    for table in ("emails", "quarantined_emails"):
        try:
            offset = 0
            while True:
                try:
                    rows = query(
                        f"SELECT id, date FROM {table}"
                        " WHERE date_parsed IS NULL AND date IS NOT NULL"
                        f" ORDER BY id LIMIT {_BATCH} OFFSET {offset}",
                        {},
                    ).mappings().all()
                except Exception as exc:
                    logging.warning(f"date_parsed backfill: could not query {table}: {exc}")
                    break

                if not rows:
                    break

                updates = []
                for row in rows:
                    try:
                        parsed = _parsedate(row["date"])
                        updates.append({"dp": parsed, "id": row["id"]})
                    except Exception:
                        pass  # unparseable date - leave date_parsed as NULL

                if updates:
                    for upd in updates:
                        try:
                            execute(
                                f"UPDATE {table} SET date_parsed = :dp"
                                " WHERE id = :id AND date_parsed IS NULL",
                                upd,
                            )
                        except Exception as exc:
                            logging.debug(
                                f"date_parsed backfill: could not update {table}"
                                f" id={upd['id']}: {exc}"
                            )
                    log(
                        "info", "System",
                        f"Backfilled date_parsed for {len(updates)} row(s) in {table}", "",
                    )

                offset += _BATCH
                if len(rows) < _BATCH:
                    break  # last batch - no more rows
        except Exception as exc:
            logging.warning(f"date_parsed backfill: unexpected error for {table}: {exc}")


def _migrate_oauth_client_secrets():
    """Encrypt legacy plaintext fetch_accounts.oauth_client_secret values.

    Rows that already decrypt with IMAP_PASSWORD_KEY are skipped, so this is
    safe to run on every startup. Values that look like Fernet tokens but do
    not decrypt (for example after a key change) are left untouched so they
    are not encrypted a second time.
    """
    from .utils.crypto import decrypt_password, encrypt_password

    migrated = 0
    offset = 0
    while True:
        try:
            rows = query(
                "SELECT id, oauth_client_secret FROM fetch_accounts"
                " WHERE oauth_client_secret IS NOT NULL AND oauth_client_secret <> ''"
                f" ORDER BY id LIMIT {_OAUTH_SECRET_MIGRATION_BATCH} OFFSET {offset}",
                {},
            ).mappings().all()
        except Exception as exc:
            logging.warning(f"oauth_client_secret migration: could not query fetch_accounts: {exc}")
            return

        if not rows:
            break

        for row in rows:
            value = row["oauth_client_secret"]
            try:
                decrypt_password(value)
                continue  # already encrypted with the current key
            except Exception:
                pass

            if value.startswith("gAAAAA"):
                logging.warning(
                    f"oauth_client_secret migration: skipping row id={row['id']} "
                    "because it looks encrypted but cannot be decrypted with IMAP_PASSWORD_KEY"
                )
                continue

            try:
                encrypted = encrypt_password(value)
                execute(
                    "UPDATE fetch_accounts SET oauth_client_secret = :encrypted"
                    " WHERE id = :id AND oauth_client_secret = :old",
                    {"encrypted": encrypted, "id": row["id"], "old": value},
                )
                migrated += 1
            except Exception as exc:
                logging.warning(
                    f"oauth_client_secret migration: could not encrypt row id={row['id']}: {exc}"
                )

        offset += _OAUTH_SECRET_MIGRATION_BATCH
        if len(rows) < _OAUTH_SECRET_MIGRATION_BATCH:
            break

    if migrated:
        log("info", "System", f"Encrypted {migrated} legacy OAuth client secret row(s)", "")


# ---------------------------------------------------------
# Startup / Shutdown Logging
# ---------------------------------------------------------
@app.on_event("startup")
async def startup_event():
    log("info", "System", "Daygle Mail Archiver API started", "")
    # Run the date_parsed backfill and OAuth secret migration in threads so they do
    # not block request handling. Errors are logged inside each function; we
    # intentionally don't await the tasks so startup completes immediately.
    asyncio.create_task(asyncio.to_thread(_backfill_date_parsed))
    asyncio.create_task(asyncio.to_thread(_migrate_oauth_client_secrets))

@app.on_event("shutdown")
async def shutdown_event():
    log("info", "System", "Daygle Mail Archiver API shutting down", "")