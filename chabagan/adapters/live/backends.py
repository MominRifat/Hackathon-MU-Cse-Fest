"""Live query-port adapters for the free local stack (pset_final/stack): Prometheus, Loki, Tempo.

Each adapter speaks its backend's HTTP API with urllib (no client library), behind its own
circuit breaker (Section 19), and returns the same core records as the fixture adapters, so the
analysis is identical whichever adapter configuration picks. The metric grid of a scenario comes
from its window (72 h backfilled with promtool, as the stack README describes), or the last 72 h.

`shift` is the replay offset (Anti-Corruption Layer): scripts/live_load.py loads a scenario into the
stack moved forward by a whole number of minutes, because Loki and Tempo search only their ingesters
for recent data. Each adapter queries at scenario time + shift and moves every timestamp it returns
back by the same amount, so the core sees scenario time and the evidence links open the real data.
"""
from __future__ import annotations

import json
import math
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from chabagan.adapters.otlp import logql, parse_spans, traceql
from chabagan.core.resilience import CircuitBreaker
from chabagan.core.telemetry import Grid, LogRec, QueryResult, Selector, Series


REQUESTS: Counter = Counter()  # HTTP requests sent per backend base URL: the platform's own load (14C)


def _get(base: str, path: str, params: dict, timeout: float) -> Any:
    REQUESTS[base.rstrip("/")] += 1
    url = f"{base.rstrip('/')}{path}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "chabagan-ops/1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - local, configured backends only
        return json.loads(resp.read().decode("utf-8"))


class PrometheusMetrics:
    backend = "prometheus"

    def __init__(self, base_url: str, grid: Grid, breaker: CircuitBreaker, timeout: float = 5.0,
                 shift: timedelta = timedelta(0)):
        self.base_url, self._grid, self.breaker, self.timeout = base_url, grid, breaker, timeout
        self.shift = shift.total_seconds()

    def grid(self) -> Grid:
        return self._grid

    def names(self) -> tuple[str, ...]:
        body = self.breaker.call(lambda: _get(self.base_url, "/api/v1/label/__name__/values", {}, self.timeout))
        return tuple(sorted(body.get("data", [])))

    def select(self, selector: Selector) -> QueryResult:
        q = selector.text()
        g = self._grid
        t0, t1 = g.start.timestamp() + self.shift, g.end.timestamp() + self.shift
        # last_over_time over one step: Prometheus' 5 min staleness lookback would otherwise repeat the
        # last sample across a scrape gap, and the gap (a no-data alert, R8) would vanish from the grid.
        # step - 1 s because 2.x range selectors include their left edge (the previous step's sample).
        params = {"query": f"last_over_time({q}[{max(1, int(g.step_seconds) - 1)}s])", "start": t0, "end": t1,
                  "step": g.step_seconds}
        body = self.breaker.call(lambda: _get(self.base_url, "/api/v1/query_range", params, self.timeout))
        try:
            ex_body = self.breaker.call(lambda: _get(self.base_url, "/api/v1/query_exemplars",
                                                     {"query": q, "start": t0, "end": t1}, self.timeout),
                                    retries=0)
        except Exception:  # exemplars are optional evidence; their absence is reported as a gap upstream
            ex_body = {"data": []}
        exemplars: dict[str, list] = {}
        for item in ex_body.get("data", []) or []:
            key = json.dumps(item.get("seriesLabels", {}), sort_keys=True)
            exemplars[key] = [{"trace_id": e.get("labels", {}).get("trace_id"), "value": e.get("value"),
                               "at": float(e.get("timestamp") or 0) - self.shift}
                              for e in item.get("exemplars", [])]
        series = []
        for r in body.get("data", {}).get("result", []):
            labels = dict(r.get("metric", {}))
            name = labels.pop("__name__", selector.name)
            values: list[Optional[float]] = [None] * g.points
            for ts, v in r.get("values", []):
                i = int(round((float(ts) - t0) / g.step_seconds))
                if 0 <= i < g.points and not math.isnan(float(v)):
                    values[i] = float(v)
            kind = "gauge" if name.endswith(("_active", "_info")) or "ejections" in name else "counter"
            series.append(Series(name, labels, tuple(values), kind,
                                 tuple(exemplars.get(json.dumps({**labels, "__name__": name}, sort_keys=True), ()))))
        link = f"{self.base_url}/graph?g0.expr={urllib.parse.quote(q)}&g0.range_input=72h"
        return QueryResult(self.backend, q, tuple(series), link)


class LokiLogs:
    backend = "loki"

    def __init__(self, base_url: str, breaker: CircuitBreaker, timeout: float = 5.0, limit: int = 2000,
                 shift: timedelta = timedelta(0)):
        self.base_url, self.breaker, self.timeout, self.limit = base_url, breaker, timeout, limit
        self.shift = shift

    def search(self, start: datetime, end: datetime, service: str = "", contains: str = "",
               trace_id: str = "") -> QueryResult:
        q = logql(service, contains, trace_id)
        params = {"query": q, "start": int((start + self.shift).timestamp() * 1e9),
                  "end": int((end + self.shift).timestamp() * 1e9),
                  "limit": self.limit, "direction": "forward"}
        body = self.breaker.call(lambda: _get(self.base_url, "/loki/api/v1/query_range", params, self.timeout))
        recs = []
        for stream in body.get("data", {}).get("result", []):
            labels = stream.get("stream", {})
            for entry in stream.get("values", []):
                ts, line = entry[0], entry[1]
                meta = entry[2] if len(entry) > 2 and isinstance(entry[2], dict) else {}
                attrs = {**labels, **meta}
                svc = attrs.pop("service_name", "") or attrs.pop("Service_Name", "") or attrs.pop("service.name", "")
                at = datetime.fromtimestamp(int(ts) / 1e9, tz=timezone.utc) - self.shift
                recs.append(LogRec("", at, svc,
                                   attrs.pop("severity_text", attrs.pop("level", "")), line,
                                   attrs.pop("trace_id", attrs.pop("traceid", "")), attrs))
        # Loki's stream order is not the export order: number lines in a canonical order instead,
        # which is the fixtures' order too (time, then service and text), so evidence ids are stable.
        recs.sort(key=lambda r: (r.time, r.service, r.body))
        recs = [replace(r, id=f"LOG-{i:03d}") for i, r in enumerate(recs, 1)]
        return QueryResult(self.backend, q, tuple(recs),
                           f"{self.base_url}/loki/api/v1/query_range?query={urllib.parse.quote(q)}")


class TempoTraces:
    backend = "tempo"

    def __init__(self, base_url: str, breaker: CircuitBreaker, timeout: float = 5.0, limit: int = 50,
                 shift: timedelta = timedelta(0)):
        self.base_url, self.breaker, self.timeout, self.limit = base_url, breaker, timeout, limit
        self.shift = shift

    def search(self, start: datetime, end: datetime, service: str = "", error_only: bool = False) -> QueryResult:
        q = traceql(service, error_only)
        params = {"q": q, "start": int((start + self.shift).timestamp()),
                  "end": int((end + self.shift).timestamp()) + 1, "limit": self.limit}
        body = self.breaker.call(lambda: _get(self.base_url, "/api/search", params, self.timeout))
        spans = []
        for t in body.get("traces", []) or []:
            spans += [s for s in self.trace(t["traceID"], start, end).items if start <= s.start <= end
                      and (not service or s.service == service) and (not error_only or s.error)]
        return QueryResult(self.backend, q, tuple(spans), f"{self.base_url}/api/search?q={urllib.parse.quote(q)}")

    def trace(self, trace_id: str, start: Optional[datetime] = None, end: Optional[datetime] = None) -> QueryResult:
        # A trace id can recur (a replay, a retried export): bound the lookup to the window searched,
        # or Tempo may answer with another copy of the same id from a different time.
        params = {} if start is None or end is None else {
            "start": int((start + self.shift).timestamp()) - 60, "end": int((end + self.shift).timestamp()) + 61}
        try:
            body = self.breaker.call(lambda: _get(self.base_url, f"/api/traces/{trace_id}", params, self.timeout))
        except Exception as exc:
            if "404" in str(exc):
                body = {}
            else:
                raise
        rs = body.get("batches") or body.get("resourceSpans") or []
        spans = parse_spans(rs)
        if self.shift:
            spans = [replace(sp, start=sp.start - self.shift) for sp in spans]
        return QueryResult(self.backend, f"trace:{trace_id}", tuple(spans),
                           f"{self.base_url}/api/traces/{trace_id}")


def last_72h(now: Optional[datetime] = None, step: int = 60) -> Grid:
    now = (now or datetime.now(timezone.utc)).replace(second=0, microsecond=0)
    return Grid(now - timedelta(minutes=72 * 60 - 1), step, 72 * 60)
