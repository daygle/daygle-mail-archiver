from cryptography.fernet import Fernet, InvalidToken
from .config import require_config

IMAP_PASSWORD_KEY = require_config("IMAP_PASSWORD_KEY")
fernet = Fernet(IMAP_PASSWORD_KEY.encode())

def encrypt_password(p: str) -> str:
    return fernet.encrypt(p.encode()).decode()

def decrypt_password(t: str) -> str:
    return fernet.decrypt(t.encode()).decode()

def decrypt_oauth_secret(value):
    """Decrypt a stored OAuth client secret, accepting legacy plaintext."""
    if not value:
        return value
    try:
        return fernet.decrypt(value.encode()).decode()
    except (InvalidToken, ValueError):
        return value
