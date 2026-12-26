"""Configuration loading shared by the API and worker processes.

Priority order (highest to lowest):
1. Environment variables
2. ``daygle_mail_archiver.conf`` (INI format)

Both processes load the same keys, so a setting documented for "the API and the
worker" can never be readable by only one of them.
"""
import configparser
import os
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import quote_plus

CONF_FILENAME = "daygle_mail_archiver.conf"

# Option names in the [security] section, keyed by configuration key.
_SECURITY_OPTIONS = {
    "SESSION_SECRET": "session_secret",
    "IMAP_PASSWORD_KEY": "imap_password_key",
    "CLAMAV_QUARANTINE_KEY": "clamav_quarantine_key",
    "ALLOWED_ORIGINS": "allowed_origins",
    "SESSION_HTTPS_ONLY": "session_https_only",
    "PUBLIC_BASE_URL": "public_base_url",
    "TRUSTED_PROXIES": "trusted_proxies",
}

_ENV_VARS = (
    "DB_NAME", "DB_USER", "DB_PASS", "DB_DSN",
    "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD",
    *_SECURITY_OPTIONS,
)


def _build_dsn(user: str, password: str, host: str, port: str, name: str) -> str:
    return f"postgresql+psycopg2://{quote_plus(user)}:{quote_plus(password)}@{host}:{port}/{name}"


class Config:
    """Configuration values from the conf file, overridden by the environment."""

    def __init__(self, search_dirs: Iterable[Path]):
        """Load the first conf file found in ``search_dirs``, then the environment."""
        self._config: dict[str, Optional[str]] = {}
        for directory in search_dirs:
            conf_file = Path(directory) / CONF_FILENAME
            if conf_file.exists():
                self._load_from_conf(conf_file)
                break
        self._load_from_environment()

    def _load_from_conf(self, conf_file: Path) -> None:
        parser = configparser.ConfigParser()
        parser.read(conf_file)

        if parser.has_section("database"):
            name = parser.get("database", "name", fallback=None)
            user = parser.get("database", "user", fallback=None)
            password = parser.get("database", "password", fallback=None)
            self._config.update(DB_NAME=name, DB_USER=user, DB_PASS=password)
            self._config.update(POSTGRES_DB=name, POSTGRES_USER=user, POSTGRES_PASSWORD=password)
            if name and user and password:
                self._config["DB_DSN"] = _build_dsn(
                    user,
                    password,
                    parser.get("database", "host", fallback="db"),
                    parser.get("database", "port", fallback="5432"),
                    name,
                )

        if parser.has_section("security"):
            for key, option in _SECURITY_OPTIONS.items():
                self._config[key] = parser.get("security", option, fallback=None)

    def _load_from_environment(self) -> None:
        for var in _ENV_VARS:
            value = os.getenv(var)
            if value:
                self._config[var] = value

        # Construct (or reconstruct) DB_DSN from POSTGRES_* values when DB_DSN is
        # not set yet or a POSTGRES_* variable is given explicitly, so the
        # database container and the applications always share credentials.
        if os.getenv("DB_DSN"):
            return
        user = self._config.get("POSTGRES_USER")
        password = self._config.get("POSTGRES_PASSWORD")
        name = self._config.get("POSTGRES_DB")
        has_postgres_env = any(
            os.getenv(var) for var in ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB")
        )
        if (has_postgres_env or not self._config.get("DB_DSN")) and user and password and name:
            self._config["DB_DSN"] = _build_dsn(
                user,
                password,
                os.getenv("POSTGRES_HOST", "db"),
                os.getenv("POSTGRES_PORT", "5432"),
                name,
            )

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """Return a configuration value, or ``default`` when it is not set."""
        value = self._config.get(key)
        return default if value is None else value

    def require(self, key: str) -> str:
        """Return a configuration value, raising RuntimeError when it is not set."""
        value = self._config.get(key)
        if not value:
            raise RuntimeError(f"{key} is not set in configuration")
        return value
