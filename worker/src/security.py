from cryptography.fernet import Fernet, InvalidToken
from config import require_config

IMAP_PASSWORD_KEY = require_config("IMAP_PASSWORD_KEY")

fernet = Fernet(IMAP_PASSWORD_KEY.encode())

def decrypt_password(token: str) -> str:
    return fernet.decrypt(token.encode()).decode()

def encrypt_password(password: str) -> str:
    """Encrypt a password for storage"""
    return fernet.encrypt(password.encode()).decode()

def decrypt_oauth_secret(value):
    """Decrypt a stored OAuth client secret, accepting legacy plaintext."""
    if not value:
        return value
    try:
        return fernet.decrypt(value.encode()).decode()
    except (InvalidToken, ValueError):
        return value
