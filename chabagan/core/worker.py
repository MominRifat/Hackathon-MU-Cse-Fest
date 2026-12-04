"""The worker: drains the transactional outbox (statement 14A, R17, Section 19).

Action dispatch, Git saga steps and notifications are written to the outbox in the same
transaction as the state change that caused them. A worker - a separate process in the R17
deployment - leases messages, runs the handler for each kind and marks them done.

- A worker that dies mid-message keeps its lease only until the lease expires; another worker
  (or the same one restarted) then claims the message again. The handler is idempotent by
  key, so a retried action is applied once and recorded as a replay.
- A failed attempt is retried with exponential backoff up to max_attempts, then parked as dead
  (visible on the dashboard) instead of looping.
- A handler may raise Permanent: the outcome is recorded and the message is not retried
  (for example the safety chain refused the action after it was queued).
- Every loop writes a heartbeat; the dead-man's switch (core/selfobs.py) watches it.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Callable, Mapping, Optional

from chabagan.core.ports import Clock, Outbox, OutboxRecord

Handler = Callable[[OutboxRecord], Mapping[str, Any]]


class Permanent(Exception):
    """The message cannot succeed by retrying; record the reason and stop."""

    def __init__(self, reason: str, outcome: Optional[Mapping[str, Any]] = None):
        super().__init__(reason)
        self.outcome = dict(outcome or {}) | {"refused": reason}


@dataclass(frozen=True)
class WorkerSettings:
    lease_seconds: float = 30.0
    max_attempts: int = 5
    backoff_seconds: float = 2.0
    backoff_cap_seconds: float = 120.0
    batch: int = 10


class Worker:
    def __init__(self, outbox: Outbox, clock: Clock, handlers: Mapping[str, Handler], name: str = "worker-1",
                 settings: WorkerSettings = WorkerSettings(), tracer: Any = None):
        self.outbox = outbox
        self.clock = clock
        self.handlers = dict(handlers)
        self.name = name
        self.settings = settings
        self.tracer = tracer
        self.processed = 0
        self.failed = 0

    def beat(self, note: str = "idle") -> None:
        self.outbox.beat(f"worker:{self.name}", self.clock.now(),
                         {"processed": self.processed, "failed": self.failed, "note": note})

    def run_once(self) -> list[dict]:
        """Claim and handle one batch. Returns what happened to each message."""
        now = self.clock.now()
        msgs = self.outbox.claim(self.name, now, self.settings.lease_seconds, self.settings.batch,
                                 tuple(self.handlers))
        report = []
        for m in msgs:
            report.append(self.handle(m))
        self.beat("busy" if msgs else "idle")
        return report

    def handle(self, m: OutboxRecord) -> dict:
        handler = self.handlers[m.kind]
        span = self.tracer.span(f"worker.{m.kind}", {"outbox.id": m.id, "outbox.attempt": m.attempts,
                                                    "stream": m.stream_id}) if self.tracer else None
        t0 = time.perf_counter()
        try:
            if span:
                span.__enter__()
            try:
                result = dict(handler(m))
            except Permanent as exc:
                self.outbox.complete(m.id, self.name, exc.outcome, self.clock.now())
                return {"id": m.id, "kind": m.kind, "status": "done", "refused": str(exc)}
            except Exception as exc:  # retry with backoff, then park as dead
                self.failed += 1
                dead = m.attempts >= self.settings.max_attempts
                delay = min(self.settings.backoff_cap_seconds, self.settings.backoff_seconds * 2 ** (m.attempts - 1))
                self.outbox.release(m.id, self.name, f"{type(exc).__name__}: {exc}", self.clock.now(),
                                    None if dead else self.clock.now() + timedelta(seconds=delay), dead=dead)
                return {"id": m.id, "kind": m.kind, "status": "dead" if dead else "retry", "error": str(exc),
                        "attempt": m.attempts}
            if not self.outbox.complete(m.id, self.name, result, self.clock.now()):
                # our lease expired and another worker owns the message now; its run is the one recorded
                return {"id": m.id, "kind": m.kind, "status": "lease_lost"}
            self.processed += 1
            return {"id": m.id, "kind": m.kind, "status": "done",
                    "ms": round((time.perf_counter() - t0) * 1000, 1)}
        finally:
            if span:
                span.__exit__(None, None, None)
