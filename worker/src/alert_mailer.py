"""Emails the alerts raised by the worker.

Sending happens on a background thread, so a slow or unreachable mail server
cannot hold up archiving. Virus detections and scan errors are raised once per
message, so only the first alert of a kind (same title) is emailed at once;
repeats are collected and sent as one summary per ``SUMMARY_INTERVAL_SECONDS``.
"""
import threading
import time
from collections import Counter, defaultdict

from db import query, execute
from security import decrypt_password

from shared import alert_email

SUMMARY_INTERVAL_SECONDS = 15 * 60
MAX_SUMMARY_LINES = 20


def _summarise(title, alerts):
    """Return the email title and text for alerts sharing ``title``."""
    messages = [message for _id, _type, message in alerts]
    if len(messages) == 1:
        return title, messages[0]

    counts = Counter(messages)
    lines = [
        f"- {message}" + (f" ({count} times)" if count > 1 else "")
        for message, count in counts.most_common(MAX_SUMMARY_LINES)
    ]
    hidden = sum(counts.values()) - sum(count for _message, count in counts.most_common(MAX_SUMMARY_LINES))
    if hidden:
        lines.append(f"- and {hidden} more")
    return f"{title} ({len(messages)} alerts)", "\n".join(lines)


class AlertMailer:
    """Queues alerts and emails them from a daemon thread."""

    def __init__(self):
        self._log = None  # set by start()
        self._pending = defaultdict(list)  # title -> [(id, alert_type, message)]
        self._last_sent = {}  # title -> time.monotonic() of the last email
        self._wake = threading.Condition()
        self._thread = None

    def start(self, log) -> None:
        """Start sending. Alerts raised before this call wait in the queue.

        ``log`` is called as ``log(level, source, message, details)``.
        """
        if self._thread is None:
            self._log = log
            self._thread = threading.Thread(target=self._run, name="alert-mailer", daemon=True)
            self._thread.start()

    def enqueue(self, alert_id: int, alert_type: str, title: str, message: str) -> None:
        with self._wake:
            self._pending[title].append((alert_id, alert_type, message))
            self._wake.notify()

    def _seconds_until_due(self, title: str, now: float) -> float:
        last_sent = self._last_sent.get(title)
        return 0.0 if last_sent is None else max(0.0, last_sent + SUMMARY_INTERVAL_SECONDS - now)

    def _take_due(self) -> list:
        """Remove and return the ``(title, alerts)`` groups that may be sent now."""
        now = time.monotonic()
        with self._wake:
            due = [title for title in self._pending if not self._seconds_until_due(title, now)]
            for title in due:
                self._last_sent[title] = now
            return [(title, self._pending.pop(title)) for title in due]

    def send_due(self) -> None:
        """Email every group that is due."""
        for title, alerts in self._take_due():
            try:
                self._send(title, alerts)
            except Exception as e:
                self._log("error", "Alert", f"Unexpected error sending alert emails: {e}", "")

    def _send(self, title: str, alerts: list) -> None:
        subject, message = _summarise(title, alerts)
        alert_email.deliver(
            [alert_id for alert_id, _type, _message in alerts],
            alerts[-1][1],
            subject,
            message,
            query=query,
            execute=execute,
            decrypt=decrypt_password,
            log=self._log,
        )

    def _wait(self) -> None:
        """Sleep until a queued alert is due, or a new one arrives."""
        with self._wake:
            now = time.monotonic()
            delay = min((self._seconds_until_due(title, now) for title in self._pending), default=None)
            if delay != 0:
                self._wake.wait(delay)

    def _run(self) -> None:
        while True:
            self._wait()
            self.send_due()


# The worker's single mailer, shared by worker.py and clamav_scanner.py.
mailer = AlertMailer()
