import hashlib
import secrets
from typing import List

from fastapi import APIRouter, Request, Form
from fastapi.responses import RedirectResponse
from sqlalchemy import text

from ..utils.config import get_config
from ..utils.db import query, execute, transaction
from ..utils.email import send_email
from ..utils.logger import log
from ..utils.passwords import hash_password, meets_password_policy, verify_password
from ..utils.templates import templates
from ..utils.web import apply_language_param, get_client_ip, set_language

router = APIRouter()

MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

# Valid hash used to equalize response time when a username does not exist,
# mitigating username enumeration via timing side-channels.
_DUMMY_BCRYPT_HASH = hash_password("timing-equalizer")


def load_user_permissions(user_id: int) -> List[str]:
    """Load permissions strictly from the new RBAC system."""
    try:
        rows = query("""
            SELECT DISTINCT p.name
            FROM permissions p
            JOIN role_permissions rp ON p.id = rp.permission_id
            JOIN user_roles ur ON rp.role_id = ur.role_id
            WHERE ur.user_id = :user_id
        """, {"user_id": user_id}).mappings().all()

        return [r["name"] for r in rows]

    except Exception as e:
        log("error", "Permissions", f"Failed to load permissions for user {user_id}: {str(e)}")
        return []


def is_setup_complete() -> bool:
    """Check if initial setup has been completed.

    Database errors propagate on purpose: treating an outage as "not set up"
    would offer the setup wizard, which creates an administrator, to anyone.
    """
    result = query("SELECT value FROM settings WHERE key = 'setup_complete'").mappings().first()
    return bool(result) and result["value"] == "true"


# ---------------------------------------------------------
# SETUP WIZARD
# ---------------------------------------------------------
@router.get("/setup")
def setup_wizard_form(request: Request):
    if is_setup_complete():
        return RedirectResponse("/login", status_code=303)
    apply_language_param(request)
    return templates.TemplateResponse("setup.html", {"request": request})


class _SetupAlreadyComplete(Exception):
    """Another request finished the setup wizard first."""


def _create_first_admin(username, password_hash, first_name, last_name, email, language) -> None:
    """Create the bootstrap administrator and close the wizard, atomically."""
    with transaction() as conn:
        # Claiming the flag first locks its row, so of two simultaneous
        # submissions only one can create an administrator.
        claimed = conn.execute(text("""
            INSERT INTO settings (key, value) VALUES ('setup_complete', 'true')
            ON CONFLICT (key) DO UPDATE SET value = 'true'
            WHERE settings.value IS DISTINCT FROM 'true'
            RETURNING key
        """)).first()
        if not claimed:
            raise _SetupAlreadyComplete()

        user_id = conn.execute(text("""
            INSERT INTO users (username, password_hash, first_name, last_name, email, language)
            VALUES (:u, :h, :fn, :ln, :e, :lang)
            RETURNING id
        """), {
            "u": username,
            "h": password_hash,
            "fn": first_name or None,
            "ln": last_name or None,
            "e": email or None,
            "lang": language,
        }).scalar_one()

        # Prefer the seeded administrator role; fall back to the first role
        # holding manage_users in case the seed was customised.
        role_id = conn.execute(text("""
            SELECT r.id
            FROM roles r
            WHERE r.name = 'administrator'
               OR EXISTS (
                    SELECT 1
                    FROM role_permissions rp
                    JOIN permissions p ON p.id = rp.permission_id
                    WHERE rp.role_id = r.id AND p.name = 'manage_users'
               )
            ORDER BY (r.name = 'administrator') DESC, r.id
            LIMIT 1
        """)).scalar()
        if role_id is None:
            raise RuntimeError("no role grants manage_users")
        conn.execute(
            text("INSERT INTO user_roles (user_id, role_id) VALUES (:user_id, :role_id)"),
            {"user_id": user_id, "role_id": role_id},
        )


@router.post("/setup")
def setup_wizard_submit(
    request: Request,
    username: str = Form(...),
    first_name: str = Form(""),
    last_name: str = Form(""),
    email: str = Form(""),
    password: str = Form(...),
    confirm_password: str = Form(...),
    language: str = Form('en')
):
    if is_setup_complete():
        return RedirectResponse("/login", status_code=303)

    set_language(request, language)

    def reject(error: str):
        return templates.TemplateResponse(
            "setup.html",
            {"request": request, "error": error,
             "username": username, "first_name": first_name, "last_name": last_name, "email": email},
        )

    if len(username) < 3:
        return reject("Username must be at least 3 characters long")
    if query("SELECT id FROM users WHERE username = :u", {"u": username}).first():
        return reject("Username already exists")
    if password != confirm_password:
        return reject("Passwords do not match")
    if not meets_password_policy(password):
        return reject("Password must include upper, lower, number and be 8+ chars")

    try:
        _create_first_admin(
            username, hash_password(password), first_name, last_name, email,
            request.session.get("language", "en"),
        )
    except _SetupAlreadyComplete:
        return RedirectResponse("/login", status_code=303)
    except Exception as e:
        log("error", "Setup", f"Failed to create administrator account: {str(e)}")
        return reject("Failed to create account. Please try again.")

    log("info", "Setup", f"Initial setup completed - Administrator '{username}' created")
    return RedirectResponse("/login?setup_complete=true", status_code=303)


# ---------------------------------------------------------
# LOGIN
# ---------------------------------------------------------
@router.get("/login")
def login_form(request: Request, setup_complete: str = ""):
    if not is_setup_complete():
        return RedirectResponse("/setup", status_code=303)

    apply_language_param(request)

    success_message = (
        "Setup complete! Please login with your new account."
        if setup_complete == "true" else None
    )

    return templates.TemplateResponse("login.html", {"request": request, "success": success_message})


@router.post("/login")
def login_submit(request: Request, username: str = Form(...), password: str = Form(...), language: str = Form('en')):
    # Ensure selected language takes effect immediately for the response
    set_language(request, language)

    def reject(error: str):
        return templates.TemplateResponse("login.html", {"request": request, "error": error})

    try:
        user = query("""
            SELECT id, username, password_hash, date_format, time_format,
                   timezone, theme_preference, enabled,
                   failed_login_attempts, locked_until, avatar_color, language,
                   session_version
            FROM users
            WHERE username = :u
        """, {"u": username}).mappings().first()

        if not user:
            # Run a dummy password check so the response time is comparable whether
            # or not the username exists, preventing enumeration by timing.
            verify_password(password, _DUMMY_BCRYPT_HASH)
            log("warning", "Auth", f"login failed for unknown user: {username}", f"IP: {get_client_ip(request)}")
            return reject("Invalid credentials")

        now = query("SELECT NOW() AS now").mappings().first()["now"]
        if user["locked_until"] and user["locked_until"] > now:
            return reject("Account is temporarily locked. Use 'Forgot Password' to unlock.")

        if not user["enabled"]:
            return reject("This account has been disabled")

        # Every account is created with a password, so a missing hash means the
        # account is not usable and must never be granted a session.
        if not user["password_hash"]:
            log(
                "warning", "Auth", f"login blocked - no password set for user: {username}",
                f"IP: {get_client_ip(request)}",
            )
            return reject("Invalid credentials")

        if not verify_password(password, user["password_hash"]):
            return reject(_register_failed_login(request, user))

        _start_session(request, user)
    except Exception as e:
        log("error", "Auth", f"login failed for user: {username} - {str(e)}")
        request.session.pop("user_id", None)
        return reject("System error. Please try again.")

    log("info", "Auth", f"login successful for user: {username}", f"IP: {get_client_ip(request)}")
    return RedirectResponse("/dashboard", status_code=303)


def _start_session(request: Request, user) -> None:
    """Record a successful login and populate the session."""
    language = request.session.get("language") or user.get("language") or "en"
    execute("""
        UPDATE users
        SET failed_login_attempts = 0, locked_until = NULL, last_login = NOW(),
            last_seen = NOW(), last_login_ip = :ip, language = :lang
        WHERE id = :id
    """, {"id": user["id"], "ip": get_client_ip(request), "lang": language})

    request.session.update({
        "user_id": user["id"],
        "username": user["username"],
        "session_version": int(user.get("session_version") or 0),
        "date_format": user["date_format"] or "%d/%m/%Y",
        "time_format": user["time_format"] or "%H:%M",
        "timezone": user["timezone"] or "Australia/Melbourne",
        "theme": user.get("theme_preference") or "system",
        "avatar_color": user.get("avatar_color") or "#007bff",
        "permissions": load_user_permissions(user["id"]),
        "language": language,
    })


def _register_failed_login(request: Request, user) -> str:
    """Count a wrong password, lock the account at the limit, return the message.

    The counter is incremented in the database, so parallel guesses cannot
    overwrite each other's count and stay below the limit.
    """
    attempts = execute("""
        UPDATE users
        SET failed_login_attempts = failed_login_attempts + 1,
            locked_until = CASE
                WHEN failed_login_attempts + 1 >= :max THEN NOW() + INTERVAL '1 minute' * :minutes
                ELSE locked_until
            END
        WHERE id = :id
        RETURNING failed_login_attempts
    """, {"id": user["id"], "max": MAX_LOGIN_ATTEMPTS, "minutes": LOCKOUT_MINUTES}).fetchone()[0]

    message = f"login failed for user: {user['username']}"
    ip = f"IP: {get_client_ip(request)}"
    if attempts >= MAX_LOGIN_ATTEMPTS:
        log("warning", "Auth", f"{message} - account locked after {attempts} attempts", ip)
        return f"Account locked. Try again in {LOCKOUT_MINUTES} minutes."
    log("warning", "Auth", message, ip)
    return f"Invalid credentials. {MAX_LOGIN_ATTEMPTS - attempts} attempts remaining."


# ---------------------------------------------------------
# LOGOUT
# ---------------------------------------------------------
@router.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ---------------------------------------------------------
# FORGOT / RESET PASSWORD
# ---------------------------------------------------------
def _hash_reset_token(token: str) -> str:
    """Digest stored in place of the token, so a leaked database or backup does
    not contain usable reset links. The token is random, so no salt is needed."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _find_user_by_reset_token(token: str):
    return query(
        "SELECT id FROM users WHERE password_reset_token = :t AND password_reset_expires > NOW()",
        {"t": _hash_reset_token(token)},
    ).mappings().first()


@router.get("/forgot-password")
def forgot_password_form(request: Request):
    apply_language_param(request)
    return templates.TemplateResponse("forgot-password.html", {"request": request})


def _send_reset_link(public_base: str, user) -> None:
    """Store a new reset token for a user and email the link (valid 1 hour)."""
    token = secrets.token_urlsafe(32)
    execute("""
        UPDATE users
        SET password_reset_token = :t, password_reset_expires = NOW() + INTERVAL '1 hour'
        WHERE id = :id
    """, {"t": _hash_reset_token(token), "id": user["id"]})

    body = (
        f"Hello {user.get('username') or ''},\n\n"
        f"A request was received to reset your Daygle Mail Archiver password. "
        f"If you did not request this, you can ignore this message.\n\n"
        f"To reset your password, visit the following link:\n{public_base}/reset-password?token={token}\n\n"
        "This link will expire in 1 hour.\n\n"
        "If you have trouble, contact your administrator.\n"
    )
    send_email(user["email"], "Reset your Daygle password", body)


@router.post("/forgot-password")
def forgot_password_submit(request: Request, email: str = Form(...), language: str = Form('en')):
    set_language(request, language)

    # Never fall back to the request's own address: it comes from the Host
    # header, so anyone could have a victim emailed a valid reset token inside a
    # link to a site they control.
    public_base = (get_config("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    if not public_base:
        log(
            "error",
            "Auth",
            "Password reset email not sent: set public_base_url (or PUBLIC_BASE_URL) to the "
            "address users open, then restart the API",
        )
        # The same for every address, so it does not reveal which accounts exist.
        return templates.TemplateResponse(
            "forgot-password.html",
            {
                "request": request,
                "error": "Password reset by email is not set up on this server. Please contact your administrator.",
            },
        )

    try:
        user = query("SELECT id, username, email FROM users WHERE lower(email) = lower(:e)", {"e": email}).mappings().first()
        if user:
            _send_reset_link(public_base, user)
    except Exception as e:
        # The response stays generic; the reason is only visible to administrators.
        log("error", "Auth", f"Failed to process a password reset request: {e}")

    # Always show the same message to avoid user enumeration
    return templates.TemplateResponse(
        "forgot-password.html",
        {"request": request, "success": "If an account exists for that email, a reset link has been sent."},
    )


@router.get("/reset-password")
def reset_password_form(request: Request, token: str = ""):
    if not token:
        return RedirectResponse("/login", status_code=303)

    apply_language_param(request)

    if not _find_user_by_reset_token(token):
        return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid or expired reset token."})

    return templates.TemplateResponse("reset-password.html", {"request": request, "token": token})


@router.post("/reset-password")
def reset_password_submit(request: Request, token: str = Form(...), password: str = Form(...), confirm_password: str = Form(...)):
    def reject(error: str):
        return templates.TemplateResponse("reset-password.html", {"request": request, "error": error, "token": token})

    if password != confirm_password:
        return reject("Passwords do not match.")
    if not meets_password_policy(password):
        return reject("Password must include upper, lower, number and be 8+ chars")

    user = _find_user_by_reset_token(token)
    if not user:
        return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid or expired reset token."})

    try:
        execute(
            """
            UPDATE users
            SET password_hash = :h, password_reset_token = NULL, password_reset_expires = NULL,
                failed_login_attempts = 0, locked_until = NULL,
                session_version = session_version + 1
            WHERE id = :id
            """,
            {"h": hash_password(password), "id": user["id"]},
        )
    except Exception as e:
        log("error", "Auth", f"Failed to reset password for user {user['id']}: {e}")
        return reject("Failed to reset password. Please try again.")

    log("warning", "Security", f"User {user['id']} reset their password")
    return templates.TemplateResponse("login.html", {"request": request, "success": "Password reset successful. Please login with your new password."})
