"""
Simplified ClamAV scanner for API import functionality.
"""
import os
import sys
import time
import pyclamd
from pathlib import Path
from typing import Optional, Tuple
from datetime import datetime, timezone

from .db import query
from .logger import log


# Locate the repository-root ``shared`` package and make it importable, whether
# running from the local checkout (api/src/utils/) or a container mount (e.g.
# /app/src/utils/ with /app/shared mounted alongside it). See utils/db.py.
def _find_shared_root() -> Path:
    current = Path(__file__).resolve().parent
    while True:
        if (current / "shared").is_dir():
            return current
        if current.parent == current:
            raise ImportError("Cannot locate the shared/ package from " + str(__file__))
        current = current.parent


_shared_root = _find_shared_root()
if str(_shared_root) not in sys.path:
    sys.path.insert(0, str(_shared_root))

from shared.clamav import (  # noqa: E402
    scan_result_details,
    MAX_SCAN_SIZE_DEFAULT,
    CLAMAV_SOCKET_TIMEOUT,
)

# Back-compat alias: some tests import the private name from this module.
_scan_result_details = scan_result_details


class ClamAVScanner:
    """Simplified ClamAV virus scanner for email import."""

    # Maximum email size to scan (100MB) - very large emails are skipped.
    # The shared default can be overridden per-instance from clamav_max_file_size.
    MAX_SCAN_SIZE = MAX_SCAN_SIZE_DEFAULT

    def __init__(self, host: str = 'clamav', port: int = 3310):
        """
        Initialise ClamAV scanner.

        Args:
            host: ClamAV daemon hostname
            port: ClamAV daemon port
        """
        self.host = host
        self.port = port
        self._scanner = None
        self._enabled = True
        self._settings_error = False
        self._action = "quarantine"
        # Settings are re-read periodically so UI changes apply without an API
        # restart, matching the worker scanner.
        self._settings_refresh_interval = 30.0
        self._last_settings_load = 0.0
        self._load_settings()
        self._last_settings_load = time.monotonic()

    def _load_settings(self):
        """Load ClamAV settings from database, with environment variable fallbacks."""
        previous_endpoint = (self.host, self.port)
        try:
            settings = query(
                """
                SELECT key, value FROM settings
                WHERE key IN ('clamav_enabled', 'clamav_host', 'clamav_port', 'clamav_action', 'clamav_max_file_size')
                """
            ).mappings().all()

            settings_dict = {s['key']: s['value'] for s in settings}

            self._enabled = str(settings_dict.get('clamav_enabled', 'true')).strip().lower() == 'true'
            self._action = settings_dict.get('clamav_action') or 'quarantine'
            self.host = settings_dict.get('clamav_host') or os.getenv('CLAMAV_HOST', 'clamav')
            try:
                self.port = int(settings_dict.get('clamav_port', os.getenv('CLAMAV_PORT', '3310')))
            except (TypeError, ValueError):
                self.port = int(os.getenv('CLAMAV_PORT', '3310'))
            try:
                # Honour the globally-configured scan size limit (bytes)
                self.MAX_SCAN_SIZE = int(settings_dict.get('clamav_max_file_size', self.MAX_SCAN_SIZE))
            except (ValueError, TypeError):
                pass
            if (self.host, self.port) != previous_endpoint:
                self._scanner = None
            self._settings_error = False

        except Exception as e:
            log("warning", "ClamAV", f"Failed to load ClamAV settings: {e}", "")
            # Keep a distinct not-ready state so callers do not silently store
            # an email without a scan when settings cannot be read.
            self._settings_error = True
            self._enabled = False
            # Use environment variables or defaults if settings can't be loaded
            self.host = os.getenv('CLAMAV_HOST', 'clamav')
            self._action = os.getenv('CLAMAV_ACTION', 'quarantine')
            try:
                self.port = int(os.getenv('CLAMAV_PORT', '3310'))
            except (TypeError, ValueError):
                self.port = 3310

    def refresh_settings(self, force: bool = False):
        """Refresh settings periodically so UI changes apply without a restart."""
        now = time.monotonic()
        if force or now - self._last_settings_load >= self._settings_refresh_interval:
            self._load_settings()
            self._last_settings_load = now

    def is_enabled(self) -> bool:
        """Check if virus scanning is enabled."""
        self.refresh_settings()
        return self._enabled

    def get_action(self) -> str:
        """Return the configured action for a detected virus."""
        return self._action

    def requires_scan(self) -> bool:
        """Whether an email must be scanned before it may be archived."""
        self.refresh_settings()
        return self._enabled or self._settings_error

    def _connect(self):
        """Connect to ClamAV daemon."""
        if self._scanner:
            return self._scanner

        try:
            scanner = pyclamd.ClamdNetworkSocket(
                host=self.host, port=self.port, timeout=CLAMAV_SOCKET_TIMEOUT
            )
            # Test connection. pyclamd may return False instead of raising when
            # clamd is reachable at the socket level but not ready to scan.
            if not scanner.ping():
                self._scanner = None
                return None
            self._scanner = scanner
            return scanner
        except Exception as e:
            log("warning", "ClamAV", f"Failed to connect to ClamAV daemon: {e}", "")
            self._scanner = None
            return None

    def scan(self, email_bytes: bytes) -> Tuple[bool, Optional[str], Optional[datetime], bool]:
        """
        Scan email content for viruses.

        Args:
            email_bytes: Raw email content as bytes

        Returns:
            Tuple of (virus_detected, virus_name, scan_timestamp, scanned).
            ``scanned`` is True ONLY when a scan actually ran against clamd.
            It is False when scanning is disabled, the email exceeds the size
            limit, or clamd is unreachable - in those cases the caller must NOT
            record ``virus_scanned = True`` (the email was not scanned, and
            claiming otherwise would corrupt the unscanned filter and the scan
            coverage metrics).
        """
        self.refresh_settings()
        if not self._enabled:
            return False, None, None, False

        # Check email size - skip scanning very large emails
        email_size = len(email_bytes)
        if email_size > self.MAX_SCAN_SIZE:
            log("warning", "ClamAV", f"Email too large to scan ({email_size} bytes, max {self.MAX_SCAN_SIZE})", "")
            return False, None, None, False

        scanner = self._connect()
        if not scanner:
            # If we can't connect, log warning and allow email through
            log("warning", "ClamAV", "ClamAV scanner not available, skipping virus scan", "")
            return False, None, None, False

        scan_timestamp = datetime.now(timezone.utc)
        try:
            # Scan the email content
            result = scanner.scan_stream(email_bytes)

            if result is None:
                # No virus detected
                return False, None, scan_timestamp, True

            # pyclamd returns {"stream": ("FOUND", "virus_name")} for a
            # detection; older versions/tests may return the tuple directly.
            status, virus_name = _scan_result_details(result)
            if status == 'FOUND':
                return True, virus_name or 'Unknown', scan_timestamp, True

            return False, None, scan_timestamp, True

        except Exception as e:
            log("warning", "ClamAV", f"Error during virus scan: {e}", "")
            # Reset cached scanner on error to force reconnection next time
            self._scanner = None
            # On error, allow email through but log the issue
            return False, None, None, False