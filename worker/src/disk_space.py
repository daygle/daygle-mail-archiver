"""Raises an alert when the disk holding the archive is running out of space.

Runs on its own thread: the first sync of a large mailbox can keep the main loop
busy for hours, and that is when a disk is most likely to fill up. The alert has
to come early, because PostgreSQL cannot store alerts once the disk is full.
"""
import os
import shutil
import threading
import time

# docker-compose.yml mounts the database volume here (read-only) so that its free
# space can be measured. Without the mount the worker's own disk is checked, which
# is the same one unless the volume was moved elsewhere.
DATABASE_VOLUME = "/db_data"

CHECK_INTERVAL_SECONDS = 5 * 60
ALERT_REPEAT_SECONDS = 24 * 60 * 60

_GB = 1024 ** 3

# Low means less than this share of the disk, capped so that a large disk does not
# raise an alert while it still has plenty of room.
LOW_SPACE_FRACTION = 0.10
LOW_SPACE_CAP_BYTES = 20 * _GB

# Free space has to exceed the limit by this factor before the alert is rearmed,
# so usage hovering around the limit does not raise it over and over.
RECOVERY_FACTOR = 1.2


class DiskSpaceMonitor:
    def __init__(self, create_alert, log):
        """``log`` is called as ``log(level, source, message, details)``."""
        self._create_alert = create_alert
        self._log = log
        self._last_alert = None  # time.monotonic() while space is low
        self._check_failed = False

    def start(self) -> None:
        threading.Thread(target=self._run, name="disk-space-monitor", daemon=True).start()

    def _run(self) -> None:
        while True:
            try:
                self.check()
                self._check_failed = False
            except Exception as e:
                if not self._check_failed:
                    self._log("warning", "Worker", f"Could not check free disk space: {e}", "")
                self._check_failed = True
            time.sleep(CHECK_INTERVAL_SECONDS)

    def check(self) -> None:
        """Alert when space becomes low, and once a day while it stays low."""
        on_database_volume = os.path.isdir(DATABASE_VOLUME)
        usage = shutil.disk_usage(DATABASE_VOLUME if on_database_volume else "/")
        limit = min(usage.total * LOW_SPACE_FRACTION, LOW_SPACE_CAP_BYTES)

        if usage.free >= limit:
            if usage.free >= limit * RECOVERY_FACTOR:
                self._last_alert = None
            return

        now = time.monotonic()
        if self._last_alert is not None and now - self._last_alert < ALERT_REPEAT_SECONDS:
            return
        self._last_alert = now
        disk = "the disk that holds the database" if on_database_volume else "the worker's disk"
        self._create_alert(
            "warning",
            "Low Disk Space",
            f"Only {usage.free / _GB:.1f} GB of {usage.total / _GB:.1f} GB is free on {disk}. "
            "Archiving stops when the disk is full.",
            f"This alert is raised below {limit / _GB:.1f} GB and repeated once a day.",
            "low_disk_space",
        )
