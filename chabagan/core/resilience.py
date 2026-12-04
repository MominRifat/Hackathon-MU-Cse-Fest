"""Circuit Breaker, Bulkhead and Retry Budget for every outbound adapter (statement Section 19).

Pure policy with an injected clock; the adapters own the I/O. One breaker per dependency, so a
dead LLM or Tempo never blocks Prometheus (bulkhead by instance). An open breaker fails fast
with BackendUnavailable, which callers turn into a labelled degraded mode or a fallback (rules
instead of the LLM).
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Optional, TypeVar

from chabagan.core.ports import Clock

T = TypeVar("T")


class BackendUnavailable(Exception):
    def __init__(self, backend: str, reason: str):
        super().__init__(f"{backend} unavailable: {reason}")
        self.backend = backend
        self.reason = reason


@dataclass
class CircuitBreaker:
    name: str
    clock: Clock
    failure_threshold: int = 3
    reset_seconds: float = 30.0
    max_concurrent: int = 4  # bulkhead: calls in flight to this dependency
    retry_budget_ratio: float = 0.2  # retries allowed as a share of recent calls
    state: str = "closed"  # closed | open | half_open
    failures: int = 0
    opened_at: Optional[datetime] = None
    last_error: str = ""
    calls: int = 0
    retries: int = 0
    transitions: list[dict] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _in_flight: int = 0

    def _move(self, state: str, why: str) -> None:
        if state != self.state:
            self.transitions.append({"at": self.clock.now().isoformat(), "from": self.state, "to": state,
                                     "why": why})
            self.state = state

    def allow(self) -> None:
        with self._lock:
            if self.state == "open":
                if self.opened_at and self.clock.now() - self.opened_at >= timedelta(seconds=self.reset_seconds):
                    self._move("half_open", "reset timeout elapsed: one trial call")
                else:
                    raise BackendUnavailable(self.name, f"circuit open after {self.failures} failures "
                                                        f"({self.last_error})")
            if self._in_flight >= self.max_concurrent:
                raise BackendUnavailable(self.name, f"bulkhead full ({self.max_concurrent} calls in flight)")
            self._in_flight += 1
            self.calls += 1

    def success(self) -> None:
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)
            self.failures = 0
            self._move("closed", "call succeeded")

    def failure(self, error: str) -> None:
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)
            self.failures += 1
            self.last_error = error[:200]
            if self.state == "half_open" or self.failures >= self.failure_threshold:
                self.opened_at = self.clock.now()
                self._move("open", f"{self.failures} consecutive failure(s): {self.last_error}")

    def may_retry(self) -> bool:
        with self._lock:
            if self.retries + 1 > max(1.0, self.calls * self.retry_budget_ratio):
                return False
            self.retries += 1
            return True

    def call(self, fn: Callable[[], T], retries: int = 1) -> T:
        attempt = 0
        while True:
            self.allow()
            try:
                result = fn()
            except BackendUnavailable:
                self.failure("unavailable")
                raise
            except Exception as exc:  # any transport or protocol error counts against the breaker
                self.failure(f"{type(exc).__name__}: {exc}")
                if attempt < retries and self.state != "open" and self.may_retry():
                    attempt += 1
                    continue
                raise BackendUnavailable(self.name, f"{type(exc).__name__}: {exc}") from exc
            self.success()
            return result

    def record(self) -> dict:
        return {"name": self.name, "state": self.state, "failures": self.failures, "last_error": self.last_error,
                "calls": self.calls, "retries": self.retries, "transitions": self.transitions[-5:]}
