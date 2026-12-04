"""Notification port adapters.

- FileNotifier appends one JSON line per notification (data/notifications.jsonl): free, local,
  and what the demo shows.
- WebhookNotifier POSTs the same JSON to a URL from the environment (CHABAGAN_NOTIFY_WEBHOOK,
  e.g. a Slack-compatible incoming webhook). It sits behind its own circuit breaker (bulkhead),
  so a dead webhook fails fast and the worker retries the outbox message later; it never blocks
  analysis or other adapters.
"""
from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path
from typing import Any, Mapping, Optional

from chabagan.core.ports import Notification
from chabagan.core.resilience import CircuitBreaker


class FileNotifier:
    name = "file"

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def send(self, n: Notification) -> Mapping[str, Any]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(n.__dict__, default=str)
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        return {"notifier": self.name, "path": str(self.path)}


class WebhookNotifier:
    name = "webhook"

    def __init__(self, url: str, breaker: CircuitBreaker, timeout: float = 5.0):
        self.url = url
        self.breaker = breaker
        self.timeout = timeout

    def send(self, n: Notification) -> Mapping[str, Any]:
        body = json.dumps({"text": f"[{n.severity}] {n.stream_id} {n.kind}: {n.summary}", **n.__dict__},
                          default=str).encode()

        def post():
            req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.status

        status = self.breaker.call(post)
        return {"notifier": self.name, "status": status}


class FanOut:
    """Send to every notifier; the file sink always records, the webhook may fail and be retried."""

    name = "fan-out"

    def __init__(self, *notifiers):
        self.notifiers = [n for n in notifiers if n is not None]

    def send(self, n: Notification) -> Mapping[str, Any]:
        return {"sent": [x.send(n) for x in self.notifiers]}


def build_notifier(file: Path, webhook: Optional[str], breaker: Optional[CircuitBreaker]) -> FanOut:
    return FanOut(FileNotifier(file),
                  WebhookNotifier(webhook, breaker) if webhook and breaker else None)
