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
from urllib.parse import quote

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

# Option names in the [database] section, with the defaults that the database
# container uses too (db/entrypoint.sh).
_DATABASE_OPTIONS = {
    "POSTGRES_DB": ("name", "daygle_mail_archiver"),
    "POSTGRES_USER": ("user", "daygle_mail_archiver"),
    "POSTGRES_PASSWORD": ("password", "change_me"),
    "POSTGRES_HOST": ("host", "db"),
    "POSTGRES_PORT": ("port", "5432"),
}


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

    @staticmethod
    def _option(parser: configparser.ConfigParser, section: str, option: str) -> Optional[str]:
        """Read an option; a ``%`` may be written as it is, or as ``%%``."""
        try:
            return parser.get(section, option, fallback=None)
        except configparser.InterpolationError:
            return parser.get(section, option, raw=True).replace("%%", "%")

    def _load_from_conf(self, conf_file: Path) -> None:
        parser = configparser.ConfigParser()
        parser.read(conf_file)

        if parser.has_section("database"):
            for key, (option, _) in _DATABASE_OPTIONS.items():
                self._config[key] = self._option(parser, "database", option)

        if parser.has_section("security"):
            for key, option in _SECURITY_OPTIONS.items():
                self._config[key] = self._option(parser, "security", option)

    def _load_from_environment(self) -> None:
        # Docker Compose passes unset variables as empty ones; those do not count.
        for var in ("DB_DSN", *_DATABASE_OPTIONS, *_SECURITY_OPTIONS):
            value = os.getenv(var)
            if value:
                self._config[var] = value

        if not self._config.get("DB_DSN"):
            self._config["DB_DSN"] = self._build_dsn()

    def _build_dsn(self) -> str:
        """The database address, from the single settings and their defaults."""
        name, user, password, host, port = (
            self._config.get(key) or default for key, (_, default) in _DATABASE_OPTIONS.items()
        )
        return (
            f"postgresql+psycopg2://{quote(user, safe='')}:{quote(password, safe='')}"
            f"@{host}:{port}/{quote(name, safe='')}"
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
