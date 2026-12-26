"""OAuth2 helper functions for Gmail and Office 365 integration"""
import logging
import requests
from datetime import datetime, timezone, timedelta
from typing import Optional
from .db import query, execute
from .crypto import encrypt_password, decrypt_password, decrypt_oauth_secret

logger = logging.getLogger(__name__)

TOKEN_URLS = {
    "gmail": "https://oauth2.googleapis.com/token",
    "o365": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
}


def store_tokens(account_id: int, access_token: str, expires_in: int, new_refresh_token: Optional[str] = None):
    """Persist an access token and, when the provider sent one, its refresh token."""
    # Providers may rotate refresh tokens (Microsoft does), so store a replacement
    # when there is one and keep the current token otherwise.
    execute(
        """
        UPDATE fetch_accounts
        SET oauth_access_token = :token,
            oauth_token_expiry = :expiry,
            oauth_refresh_token = COALESCE(:refresh_token, oauth_refresh_token)
        WHERE id = :id
        """,
        {
            "token": encrypt_password(access_token),
            "expiry": datetime.now(timezone.utc) + timedelta(seconds=expires_in),
            "refresh_token": encrypt_password(new_refresh_token) if new_refresh_token else None,
            "id": account_id,
        },
    )


def _refresh_token(account_id: int, provider: str) -> Optional[str]:
    """Redeem the stored refresh token; persist the result; return the access token."""
    account = query(
        """
        SELECT oauth_client_id, oauth_client_secret, oauth_refresh_token
        FROM fetch_accounts
        WHERE id = :id
        """,
        {"id": account_id}
    ).mappings().first()

    if not account or not account["oauth_refresh_token"]:
        return None

    try:
        refresh_token = decrypt_password(account["oauth_refresh_token"])
    except Exception:
        return None

    # No scope: the provider then grants exactly what the user authorised, which
    # also works for accounts authorised with an older, narrower scope.
    data = {
        "client_id": account["oauth_client_id"],
        "client_secret": decrypt_oauth_secret(account["oauth_client_secret"]),
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
    }

    try:
        response = requests.post(TOKEN_URLS[provider], data=data, timeout=30)
    except requests.exceptions.RequestException as e:
        logger.warning("OAuth refresh request failed for account %s: %s", account_id, e)
        return None

    if response.status_code != 200:
        logger.warning(
            "OAuth refresh failed for account %s (HTTP %s): %s",
            account_id,
            response.status_code,
            response.text[:300],
        )
        return None

    try:
        token_data = response.json()
        access_token = token_data["access_token"]
        expires_in = token_data.get("expires_in", 3600)
        new_refresh_token = token_data.get("refresh_token") or None
    except (ValueError, KeyError) as e:
        logger.warning("OAuth refresh returned an invalid payload for account %s: %s", account_id, e)
        return None

    store_tokens(account_id, access_token, expires_in, new_refresh_token)
    return access_token


def refresh_gmail_token(account_id: int) -> Optional[str]:
    """Refresh Gmail access token using refresh token"""
    return _refresh_token(account_id, "gmail")


def refresh_o365_token(account_id: int) -> Optional[str]:
    """Refresh Office 365 access token using refresh token"""
    return _refresh_token(account_id, "o365")


def get_valid_token(account_id: int, account_type: str) -> Optional[str]:
    """Get a valid access token, refreshing if necessary"""
    account = query(
        """
        SELECT oauth_access_token, oauth_token_expiry
        FROM fetch_accounts
        WHERE id = :id
        """,
        {"id": account_id}
    ).mappings().first()
    
    if not account:
        return None
    
    # Check if token is still valid (with 5 minute buffer)
    if account["oauth_access_token"] and account["oauth_token_expiry"]:
        if account["oauth_token_expiry"] > datetime.now(timezone.utc) + timedelta(minutes=5):
            # Decrypt the access token before returning
            try:
                return decrypt_password(account["oauth_access_token"])
            except Exception:
                pass  # Token decryption failed, try refreshing
    
    # Token expired or missing, refresh it
    if account_type == "gmail":
        return refresh_gmail_token(account_id)
    elif account_type == "o365":
        return refresh_o365_token(account_id)
    
    return None
