"""R13: the platform observes itself (statement Sections 14B and 18).

- Spans: one per pipeline stage, worker message, tool call and LLM call. The recorder keeps a
  ring buffer for the UI and hands finished spans to an exporter port (OTLP/HTTP to the Collector
  when configured). Trace and span ids follow W3C sizes so the Collector accepts them unchanged.
- Its own SLO: availability and latency of the platform API, from its own request records, with a
  fast-burn check over a long and a short window (the same arithmetic as R1, on itself).
- A dead-man's switch: the worker writes a heartbeat to the shared store every loop; a stale
  heartbeat is an alert, and /metrics exports the heartbeat time so an external Prometheus rule
  (config/prometheus/platform-rules.yaml) fires even when the whole platform is down.
- The three 14B alerts, each with a condition, an observation window and a recovery condition:
  (1) page burn on the indicator, (2) worker stalled or action-queue age over threshold,
  (3) a self-healing controller reverted a platform action. Every transition is an event in the
  META-ALERTS stream (firing, then clearing), so the evidence survives restarts and is notified
  through the outbox like any other domain event.
"""
from __future__ import annotations

import os
import threading
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Iterator, Mapping, Optional

from chabagan.core.metrics import LATENCY_BUCKETS
from chabagan.core.notify import notifications_for
from chabagan.core.ports import AuditStore, Clock, NewEvent

ALERTS_STREAM = "META-ALERTS"

# ---------------------------------------------------------------- spans


@dataclass
class SpanRec:
    trace_id: str
    span_id: str
    parent_id: Optional[str]
    name: str
    start_ns: int
    end_ns: int = 0
    attributes: dict = field(default_factory=dict)
    status: str = "ok"
    error: str = ""

    @property
    def ms(self) -> float:
        return round((self.end_ns - self.start_ns) / 1e6, 2)


class SpanRecorder:
    """A minimal tracer (no SDK in the core). Thread-local parent stack; finished spans go to `export`."""

    def __init__(self, service: str, instance: str, export: Optional[Callable[[list[SpanRec]], None]] = None,
                 keep: int = 2000):
        self.service = service
        self.instance = instance
        self.export = export
        self.spans: deque[SpanRec] = deque(maxlen=keep)
        self._local = threading.local()
        self._lock = threading.Lock()
        self.exported = 0
        self.export_errors = 0

    def _stack(self) -> list[SpanRec]:
        if not hasattr(self._local, "stack"):
            self._local.stack = []
        return self._local.stack

    @contextmanager
    def span(self, name: str, attributes: Optional[Mapping[str, Any]] = None) -> Iterator[SpanRec]:
        stack = self._stack()
        parent = stack[-1] if stack else None
        s = SpanRec(parent.trace_id if parent else os.urandom(16).hex(), os.urandom(8).hex(),
                    parent.span_id if parent else None, name, time.time_ns(), attributes=dict(attributes or {}))
        stack.append(s)
        try:
            yield s
        except BaseException as exc:
            s.status, s.error = "error", f"{type(exc).__name__}: {exc}"[:300]
            raise
        finally:
            s.end_ns = time.time_ns()
            stack.pop()
            with self._lock:
                self.spans.append(s)
            if self.export:
                try:
                    self.export([s])
                    self.exported += 1
                except Exception:  # the exporter is an outbound adapter: its failure never fails the work
                    self.export_errors += 1

    def recent(self, limit: int = 200, name_prefix: str = "") -> list[dict]:
        with self._lock:
            items = [s for s in self.spans if s.name.startswith(name_prefix)][-limit:]
        return [{"trace_id": s.trace_id, "span_id": s.span_id, "parent_id": s.parent_id, "name": s.name,
                 "ms": s.ms, "status": s.status, "error": s.error, "attributes": s.attributes,
                 "start": datetime.fromtimestamp(s.start_ns / 1e9).isoformat()} for s in reversed(items)]

    def summary(self) -> dict:
        with self._lock:
            spans = list(self.spans)
        by: dict[str, list[float]] = {}
        for s in spans:
            by.setdefault(s.name.split(".")[0], []).append(s.ms)
        return {k: {"count": len(v), "avg_ms": round(sum(v) / len(v), 2), "p95_ms": _pct(v, 0.95)}
                for k, v in sorted(by.items())} | {"_export": {"exported": self.exported, "errors": self.export_errors}}


def _pct(values: list[float], q: float) -> Optional[float]:
    if not values:
        return None
    v = sorted(values)
    return round(v[min(len(v) - 1, int(q * len(v)))], 2)


# ---------------------------------------------------------------- the platform's own SLO


@dataclass(frozen=True)
class PlatformSLO:
    availability_objective: float = 0.995  # non-5xx share of platform API requests
    latency_threshold_ms: float = 500.0
    latency_objective: float = 0.95  # share of requests faster than the threshold
    long_minutes: int = 60
    short_minutes: int = 5
    page_burn: float = 14.4


class RequestStats:
    """Per-minute buckets of the platform's own API requests (rate, errors, latency)."""

    def __init__(self, clock: Clock, keep_minutes: int = 180):
        self.clock = clock
        self.buckets: deque[dict] = deque(maxlen=keep_minutes)
        self._recent: deque[tuple[float, int, float]] = deque(maxlen=5000)
        self._lock = threading.Lock()
        self.by_route: dict[str, dict] = {}
        # cumulative since start, for /metrics (14B): counters never reset while the instance lives
        self._http: dict[tuple[str, str], int] = {}
        self._buckets = [0] * len(LATENCY_BUCKETS)
        self._sum, self._count = 0.0, 0
        self._sli = {"good": 0, "bad": 0}
        self._excluded: dict[str, int] = {}

    def count(self, route: str, status: int, ms: float, excluded_by: Optional[str] = None) -> None:
        """Cumulative counters. A request left out of the indicator is counted under the rule that
        left it out, so the exclusion is visible and not silent."""
        with self._lock:
            k = (route, f"{int(status) // 100}xx")
            self._http[k] = self._http.get(k, 0) + 1
            if excluded_by:
                self._excluded[excluded_by] = self._excluded.get(excluded_by, 0) + 1
                return
            self._sli["bad" if status >= 500 else "good"] += 1
            secs = ms / 1000.0
            self._sum += secs
            self._count += 1
            for i, le in enumerate(LATENCY_BUCKETS):
                if secs <= le:
                    self._buckets[i] += 1
                    break

    def cumulative(self) -> dict:
        with self._lock:
            return {"http": dict(self._http), "buckets": list(self._buckets), "sum": round(self._sum, 6),
                    "count": self._count, "sli": dict(self._sli), "excluded": dict(self._excluded)}

    def record(self, route: str, status: int, ms: float) -> None:
        now = self.clock.now()
        minute = now.replace(second=0, microsecond=0)
        ts = now.timestamp()
        with self._lock:
            self._recent.append((ts, int(status), float(ms)))
            cutoff = ts - 60.0
            while self._recent and self._recent[0][0] < cutoff:
                self._recent.popleft()
            if not self.buckets or self.buckets[-1]["minute"] != minute:
                self.buckets.append({"minute": minute, "total": 0, "errors": 0, "slow": 0, "ms": []})
            b = self.buckets[-1]
            b["total"] += 1
            b["errors"] += status >= 500
            b["slow"] += ms > PlatformSLO.latency_threshold_ms
            if len(b["ms"]) < 5000:
                b["ms"].append(ms)
            r = self.by_route.setdefault(route, {"count": 0, "errors": 0, "ms": deque(maxlen=500)})
            r["count"] += 1
            r["errors"] += status >= 500
            r["ms"].append(ms)

    def recent_http(self, window_seconds: int = 60) -> dict:
        ts = self.clock.now().timestamp()
        cutoff = ts - window_seconds
        with self._lock:
            while self._recent and self._recent[0][0] < cutoff:
                self._recent.popleft()
            items = list(self._recent)
            total = self._count
        elapsed = min(float(window_seconds), max(1.0, ts - items[0][0])) if items else float(window_seconds)
        errors_5xx = sum(1 for _, st, _ in items if st >= 500)
        mean_ms = round(sum(m for _, _, m in items) / len(items), 1) if items else 0.0
        return {"window_seconds": int(round(elapsed)), "rate_per_second": round(len(items) / elapsed, 2),
                "recent_count": len(items), "total": total, "errors_5xx": errors_5xx, "recent_mean_ms": mean_ms}

    def window(self, minutes: int) -> dict:
        cut = self.clock.now().replace(second=0, microsecond=0) - timedelta(minutes=minutes - 1)
        with self._lock:
            bs = [b for b in self.buckets if b["minute"] >= cut]
        total = sum(b["total"] for b in bs)
        ms = [m for b in bs for m in b["ms"]]
        return {"minutes": minutes, "requests": total, "errors": sum(b["errors"] for b in bs),
                "slow": sum(b["slow"] for b in bs), "p50_ms": _pct(ms, 0.5), "p95_ms": _pct(ms, 0.95),
                "p99_ms": _pct(ms, 0.99), "rps": round(total / (minutes * 60), 3)}

    def slo(self, spec: PlatformSLO = PlatformSLO()) -> dict:
        out = {"objective": {"availability": spec.availability_objective,
                             "latency": f"{spec.latency_objective:.0%} under {spec.latency_threshold_ms:g} ms"},
               "method": "occurrences over the platform's own API requests (this instance)"}
        for name, mins in (("long", spec.long_minutes), ("short", spec.short_minutes)):
            w = self.window(mins)
            n = w["requests"]
            err = w["errors"] / n if n else None
            slow = w["slow"] / n if n else None
            out[name] = w | {
                "availability": None if err is None else round(1 - err, 5),
                "availability_burn": None if err is None else round(err / (1 - spec.availability_objective), 2),
                "latency_burn": None if slow is None else round(slow / (1 - spec.latency_objective), 2)}
        lb, sb = out["long"]["availability_burn"], out["short"]["availability_burn"]
        out["paging"] = bool(lb is not None and sb is not None and lb >= spec.page_burn and sb >= spec.page_burn)
        with self._lock:
            out["routes"] = {k: {"count": v["count"], "errors": v["errors"], "p95_ms": _pct(list(v["ms"]), 0.95)}
                             for k, v in sorted(self.by_route.items(), key=lambda kv: -kv[1]["count"])[:15]}
        return out


# ---------------------------------------------------------------- dead-man's switch


def deadman(heartbeats: Mapping[str, tuple[datetime, dict]], now: datetime, max_age_seconds: float) -> dict:
    workers = {k: v for k, v in heartbeats.items() if k.startswith("worker:")}
    rows = {k: {"age_seconds": round((now - ts).total_seconds(), 1), "info": info,
                "alive": (now - ts).total_seconds() <= max_age_seconds} for k, (ts, info) in workers.items()}
    return {"max_age_seconds": max_age_seconds, "workers": rows, "any_alive": any(r["alive"] for r in rows.values()),
            "tripped": not any(r["alive"] for r in rows.values())}


# ---------------------------------------------------------------- the three 14B alerts

RULES = {
    "indicator-page-burn": {
        "title": "Indicator crosses the page burn threshold",
        "condition": "burn rate >= 14.4 over both 1 h and 5 min (page tier) on the availability SLI",
        "window": "1 h long, 5 min short (multi-window)",
        "recovery": "the 5-min burn falls below 14.4 and stays below it for the hold period",
        "source": "R8 evaluator over the fixture counters; clearing after a remediation is projected (simulated) "
                  "when no post-fix telemetry exists"},
    "worker-stalled-or-queue-age": {
        "title": "Worker stalled or action queue too old",
        "condition": "no worker heartbeat for longer than {stall}s, or the oldest ready outbox message is older "
                     "than {age}s",
        "window": "evaluated every loop over the last {stall}s",
        "recovery": "a fresh heartbeat and the oldest ready message younger than {age}s",
        "source": "the shared store (heartbeats and outbox); measured"},
    "self-heal-reverted-platform-action": {
        "title": "A self-healing controller reverted a platform action",
        "condition": "a GitOps controller event (self-heal or drift correction) restores a value that the "
                     "platform's own principal had set",
        "window": "within one controller interval (or 15 min) after the platform action",
        "recovery": "the platform's value reaches the controller's source of truth (Git) and holds for one interval",
        "source": "change events (k8s audit + GitOps) and the R11 saga's sync; replayed from fixtures"},
}


class AlertBook:
    """Alert state is folded from the META-ALERTS stream; a transition is recorded once (idempotent)."""

    def __init__(self, store: AuditStore, clock: Clock, actor: str = "chabagan-meta", stall_seconds: float = 30,
                 age_seconds: float = 60):
        self.store = store
        self.clock = clock
        self.actor = actor
        self.params = {"stall": f"{stall_seconds:g}", "age": f"{age_seconds:g}"}

    def rules(self) -> dict:
        return {k: {f: v.format(**self.params) for f, v in r.items()} for k, r in RULES.items()}

    def state(self) -> dict[str, dict]:
        st: dict[str, dict] = {}
        for e in self.store.load(ALERTS_STREAM):
            k = f"{e.data['alert']}|{e.data.get('scope', '')}"
            row = st.setdefault(k, {"alert": e.data["alert"], "scope": e.data.get("scope", ""), "firing": False,
                                    "history": []})
            row["history"].append({"event": e.event_type, "at": e.data.get("at") or e.timestamp.isoformat(),
                                   "recorded": e.timestamp.isoformat(), "note": e.note,
                                   "label": e.data.get("label", "measured")})
            row["firing"] = e.event_type == "alert_firing"
        return st

    def transition(self, alert: str, scope: str, firing: bool, at: datetime, note: str, label: str = "measured",
                   evidence: Optional[dict] = None) -> bool:
        cur = self.state().get(f"{alert}|{scope}")
        etype = "alert_firing" if firing else "alert_cleared"
        if cur and any(h["event"] == etype and h["at"] == at.isoformat() for h in cur["history"]):
            return False  # this transition was already recorded (a replay re-evaluates the same episode)
        if cur and cur["firing"] == firing or (not cur and not firing):
            return False
        ev = NewEvent("alert_firing" if firing else "alert_cleared", self.actor, "platform", note,
                      {"alert": alert, "scope": scope, "at": at.isoformat(), "label": label,
                       "rule": self.rules()[alert], "evidence": evidence or {}})
        self.store.append(ALERTS_STREAM, [ev], self.clock.now(), None, None, notifications_for(ALERTS_STREAM, [ev]))
        return True

    def view(self) -> dict:
        st = self.state()
        return {"rules": self.rules(), "alerts": sorted(st.values(), key=lambda r: (r["alert"], r["scope"]))}


def eval_worker(book: AlertBook, heartbeats, stats: dict, now: datetime, stall_seconds: float,
                age_seconds: float) -> dict:
    dm = deadman(heartbeats, now, stall_seconds)
    age = stats.get("oldest_ready_age_seconds", 0.0)
    firing = dm["tripped"] or age > age_seconds
    why = ("no worker heartbeat within " + f"{stall_seconds:g}s" if dm["tripped"] else
           f"oldest ready message is {age:g}s old (> {age_seconds:g}s)") if firing else \
        f"heartbeat fresh; oldest ready message {age:g}s"
    book.transition("worker-stalled-or-queue-age", "platform", firing, now, why, "measured",
                    {"deadman": dm, "queue": stats})
    return {"firing": firing, "reason": why, "deadman": dm}


def eval_page_burn(book: AlertBook, scenario: str, analysis: dict, saga: Optional[dict] = None) -> list[dict]:
    """Replay the scenario's availability page episodes; a remediation's verified hold clears an open one."""
    out = []
    sli = next((s for s in (analysis.get("observe") or {}).get("slis", []) if s.get("kind") == "availability"), None)
    for ep in (sli or {}).get("page_episodes", []):
        fired = datetime.fromisoformat(ep["start"])
        book.transition("indicator-page-burn", f"{scenario}:{sli['id']}", True, fired,
                        f"{sli['id']} page burn from {ep['start'][11:16]}", "measured", {"episode": ep})
        cleared, label = (datetime.fromisoformat(ep["cleared"]), "measured") if ep.get("cleared") else (None, "")
        ver = ((saga or {}).get("steps") or [{}])[-1].get("result") if saga else None
        if cleared is None and ver and ver.get("symptom_resolved"):
            cleared, label = datetime.fromisoformat(ver["window"]["end"]), "simulated"
        if cleared:
            book.transition("indicator-page-burn", f"{scenario}:{sli['id']}", False, cleared,
                            f"5-min burn below 14.4 through the hold ending {cleared.strftime('%H:%M')}", label,
                            {"verify": ver} if label == "simulated" else {"episode": ep})
        out.append({"fired": fired.isoformat(), "cleared": cleared.isoformat() if cleared else None, "label": label})
    return out


def eval_self_heal(book: AlertBook, scenario: str, changes: list, platform_principals: tuple[str, ...],
                   saga: Optional[dict] = None) -> list[dict]:
    """A platform write (k8s audit by the platform's principal) undone by a controller event = alert (3)."""
    out = []
    mine = [c for c in changes if c.source == "k8s_audit" and c.verb in ("patch", "update")
            and any(p in c.author for p in platform_principals)]
    ctrl = [c for c in changes if c.source == "gitops" and any(w in str(c.extra.get("result", "")).lower() + c.verb
                                                                for w in ("drift", "self-heal", "selfheal"))]
    for p in mine:
        rev = next((c for c in sorted(ctrl, key=lambda c: c.at) if c.at > p.at), None)
        if not rev:
            continue
        scope = f"{scenario}:{p.object or p.extra.get('resource', '')}"
        book.transition("self-heal-reverted-platform-action", scope, True, rev.at,
                        f"{rev.id} ({rev.extra.get('controller', rev.author)}) at {rev.at.strftime('%H:%M')} undid "
                        f"the platform's {p.verb} of {p.object or p.extra.get('resource')} at {p.at.strftime('%H:%M')}",
                        "measured", {"platform_action": p.id, "controller_event": rev.id})
        cleared = None
        if saga and saga.get("status") == "completed":
            sync = next((s["result"] for s in saga["steps"] if s["step"] == "sync"), None)
            hold = next((s["result"] for s in saga["steps"] if s["step"] == "verify"), None)
            if sync and hold and hold.get("cause_removed"):
                cleared = datetime.fromisoformat(hold["window"]["end"])
                book.transition("self-heal-reverted-platform-action", scope, False, cleared,
                                f"the value is in Git ({sync['revision']}) and held through "
                                f"{cleared.strftime('%H:%M')}: the controller now keeps it", "simulated",
                                {"saga": saga["saga_id"]})
        out.append({"fired": rev.at.isoformat(), "cleared": cleared.isoformat() if cleared else None})
    return out


class RequestLog:
    """The last requests this instance served and the error lines it logged, each stamped with the
    instance and the version it runs. This is what a release gate and a self-incident read (14A)."""

    SKIP = ("/metrics", "/meta", "/health", "/ready", "/static", "/favicon")  # not user traffic

    def __init__(self, clock: Clock, instance: str, version: str, service: str = "chabagan-api", keep: int = 5000):
        self.clock, self.instance, self.version, self.service = clock, instance, version, service
        self.requests: deque[dict] = deque(maxlen=keep)
        self.logs: deque[dict] = deque(maxlen=500)
        self._lock = threading.Lock()
        self._n = 0

    def record(self, route: str, status: int, ms: float) -> None:
        path = route.split(" ")[-1]  # the route key carries the method: "GET /health"
        if path == "/" or path.startswith(self.SKIP):
            return
        at = self.clock.now().isoformat()
        with self._lock:
            self._n += 1
            self.requests.append({"id": f"{self.instance}-{self._n}", "at": at, "route": route, "status": int(status),
                                  "ms": round(ms, 1), "version": self.version, "instance": self.instance})
            if status >= 500:
                self.logs.append({"at": at, "level": "error", "message":
                                  f"request failed status={status} route={route} "
                                  f"image={self.service}:{self.version} instance={self.instance}"})

    def since(self, since: Optional[datetime]) -> dict:
        cut = since.isoformat() if since else ""
        with self._lock:
            return {"instance": self.instance, "version": self.version,
                    "requests": [r for r in self.requests if r["at"] >= cut],
                    "logs": [row for row in self.logs if row["at"] >= cut]}
