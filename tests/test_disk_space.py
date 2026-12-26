"""Tests for the worker's low disk space alert."""

import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

WORKER_SRC = Path(__file__).resolve().parent.parent / "worker" / "src"
sys.path.insert(0, str(WORKER_SRC))

import disk_space  # noqa: E402

GB = 1024 ** 3


@pytest.fixture
def disk(monkeypatch):
    """A monitor with a controllable disk, clock and database mount."""
    state = SimpleNamespace(total=100, free=50, now=1000.0, mounted=True, alerts=[], paths=[])

    def disk_usage(path):
        state.paths.append(path)
        return SimpleNamespace(total=state.total * GB, free=state.free * GB)

    monkeypatch.setattr(disk_space.shutil, "disk_usage", disk_usage)
    monkeypatch.setattr(disk_space.os.path, "isdir", lambda path: state.mounted)
    monkeypatch.setattr(disk_space.time, "monotonic", lambda: state.now)
    monitor = disk_space.DiskSpaceMonitor(lambda *args: state.alerts.append(args), lambda *args: None)

    def check(free):
        state.free = free
        monitor.check()
        return len(state.alerts)

    state.check = check
    return state


@pytest.mark.parametrize("total, free, low", [
    (100, 11, False),
    (100, 9, True),
    (4000, 30, False),  # under 1%, but still plenty of room
    (4000, 19, True),
])
def test_low_space_limit(disk, total, free, low):
    disk.total = total
    assert disk.check(free) == int(low)


def test_alert_uses_the_existing_trigger_and_names_the_disk(disk):
    disk.check(5)
    alert_type, _title, message, _details, trigger_key = disk.alerts[0]
    assert (alert_type, trigger_key) == ("warning", "low_disk_space")
    assert "5.0 GB of 100.0 GB" in message and "database" in message
    assert disk.paths == [disk_space.DATABASE_VOLUME]


def test_worker_disk_is_checked_without_the_database_mount(disk):
    disk.mounted = False
    disk.check(5)
    assert disk.paths == ["/"]
    assert "the worker's disk" in disk.alerts[0][2]


def test_alert_is_repeated_once_a_day_while_space_stays_low(disk):
    assert disk.check(5) == 1
    assert disk.check(4) == 1
    disk.now += disk_space.ALERT_REPEAT_SECONDS
    assert disk.check(4) == 2


def test_alert_is_rearmed_only_after_a_clear_recovery(disk):
    assert disk.check(9) == 1
    disk.check(11)
    assert disk.check(9) == 1
    disk.check(15)
    assert disk.check(9) == 2


def test_failing_check_is_logged_once_and_keeps_running(monkeypatch):
    class Stop(BaseException):
        pass

    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 3:
            raise Stop

    logged = []
    monitor = disk_space.DiskSpaceMonitor(None, lambda *entry: logged.append(entry))
    monkeypatch.setattr(disk_space.time, "sleep", sleep)
    monkeypatch.setattr(disk_space.shutil, "disk_usage", lambda path: (_ for _ in ()).throw(OSError("gone")))

    with pytest.raises(Stop):
        monitor._run()
    assert len(logged) == 1


def test_monitor_runs_on_a_daemon_thread(monkeypatch):
    checked = threading.Event()
    monitor = disk_space.DiskSpaceMonitor(None, None)
    monkeypatch.setattr(monitor, "check", checked.set)
    monitor.start()
    assert checked.wait(5)
    assert all(t.daemon for t in threading.enumerate() if t.name == "disk-space-monitor")
