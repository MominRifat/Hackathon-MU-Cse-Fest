"""Independent telemetry paths with automatic failover (statement 14C, Figure 7).

A port may be served by several independent paths, tried in order of preference: a Prometheus and its
replica, or a live backend and the platform's own telemetry archive. FailoverQuery wraps them behind
the same port, so the pipeline does not know how many there are:

  * a call goes to the preferred path; if it raises (backend down, timeout, breaker open) the next
    path is tried, and the switch is recorded with the reason;
  * each path keeps its own circuit breaker in the adapter, so after a failure the dead path fails fast
    and later calls go straight to the backup (no per-call timeout tax during an outage);
  * when every path has failed the call raises PathsExhausted, a BackendUnavailable: for metrics the
    chain ends in read-only mode, for traces and logs the analysis continues, labelled degraded;
  * every result says which path served it (QueryResult.note), so evidence is labelled by provenance.

Paths are replicas of the same data, so switching mid-analysis does not change what is measured;
the record says when it happened, so a reviewer can check that claim.
"""
from __future__ import annotations

import threading
from dataclasses import replace
from datetime import datetime
from typing import Any, Callable, Optional

from chabagan.core.resilience import BackendUnavailable
from chabagan.core.telemetry import QueryResult


class PathsExhausted(BackendUnavailable):
    """Every independent path of a port failed."""


class FailoverQuery:
    LOCAL = frozenset({"grid"})  # answered from configuration, no I/O: always from the preferred path

    def __init__(self, port: str, paths: list[tuple[str, Any]], now: Optional[Callable[[], datetime]] = None):
        if not paths:
            raise ValueError(f"{port}: at least one path")
        self.port, self.paths, self._now = port, list(paths), now
        self.events: list[dict] = []
        self.served: dict[str, int] = {name: 0 for name, _ in paths}
        self._lock = threading.Lock()

    def __getattr__(self, method: str):
        if method.startswith("_"):
            raise AttributeError(method)
        if method in self.LOCAL:
            return getattr(self.paths[0][1], method)
        if not callable(getattr(self.paths[0][1], method, None)):
            raise AttributeError(method)

        def call(*args, **kwargs):
            errors = []
            for i, (name, adapter) in enumerate(self.paths):
                try:
                    result = getattr(adapter, method)(*args, **kwargs)
                except Exception as exc:  # noqa: BLE001 - any failure of a path is a reason to try the next
                    errors.append(f"{name}: {type(exc).__name__}: {exc}"[:240])
                    nxt = self.paths[i + 1][0] if i + 1 < len(self.paths) else None
                    self._record(method, name, nxt, errors[-1])
                    continue
                with self._lock:
                    self.served[name] += 1
                if i and isinstance(result, QueryResult):  # provenance: served by a backup path
                    lead = result.note + "; " if result.note else ""
                    result = replace(result, note=lead + f"via backup path {name}")
                return result
            raise PathsExhausted(self.port, f"all {len(self.paths)} paths failed: " + " | ".join(errors))

        return call

    def _record(self, method: str, failed: str, to: Optional[str], error: str) -> None:
        at = self._now().isoformat() if self._now else None
        with self._lock:
            # one event per switch (from -> to), not per call: after the first failure the breaker fails
            # fast, and each later call that takes the same detour only counts
            ev = next((e for e in self.events if e["from"] == failed and e["to"] == to), None)
            if ev:
                ev["calls"] += 1
                ev["last_at"] = at
                return
            self.events.append({"port": self.port, "method": method, "from": failed, "to": to,
                                "error": error, "calls": 1, "at": at, "last_at": at})

    def record(self) -> dict:
        with self._lock:
            used = [n for n, c in self.served.items() if c]
            return {"paths": [n for n, _ in self.paths], "preferred": self.paths[0][0], "served": dict(self.served),
                    "failed_over": bool(self.events), "used": used, "events": list(self.events)}


def failover_records(ports: Any) -> dict:
    """The failover record of each port that has several paths (for the analysis output)."""
    out = {}
    for name in ("metrics", "logs", "traces"):
        port = getattr(ports, name, None)
        if isinstance(port, FailoverQuery):
            out[name] = port.record()
    return out
