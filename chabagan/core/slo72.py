"""R8: evaluate SLOs over 72 hours of 1-minute counters.

What this module handles, each visibly:
  * counter resets (a pod restart): the increase after a drop is the new value, never negative;
  * scrape gaps (None samples): those minutes are "no data", never zero; the traffic of the gap
    is counted once, at the first sample after it; a no-data alert fires for the gap and clears;
  * all four burn-rate tiers, each needing its long AND short window over the factor;
  * Occurrences (count requests) and Timeslices (count good minutes) - both are computed for every
    indicator so the difference is shown; the configured one decides;
  * a low-traffic guard: a window with fewer events than `min_events` is not paged on (1 failure
    in 12 payouts is 8% but means nothing), and the guard says so;
  * latency, per-merchant and per-route indicators, defined only by selectors in configuration;
  * export as Prometheus recording/alerting rules and OpenSLO documents.

Pure arithmetic over the MetricsQuery port; no backend, no YAML.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

from chabagan.core.slo import BurnTier
from chabagan.core.telemetry import Grid, MetricsQuery, QueryBudget, Selector, Series

OCCURRENCES, TIMESLICES = "occurrences", "timeslices"


@dataclass(frozen=True)
class SliSpec:
    id: str
    service: str
    kind: str  # availability | latency | merchant | route
    description: str
    good: tuple[Selector, ...]
    bad: tuple[Selector, ...] = ()
    total: tuple[Selector, ...] = ()  # give bad or total; the other is derived
    objective: float = 0.999
    method: str = OCCURRENCES
    slice_good_ratio: float = 0.95  # timeslices: a minute is good when its good ratio reaches this
    min_events: int = 0  # low-traffic guard over each long window
    onset_ratio: float = 0.0  # a minute counts as "bad" for onset when its bad ratio exceeds this (0: 10x budget)

    def __post_init__(self) -> None:
        if not 0 < self.objective < 1:
            raise ValueError(f"{self.id}: objective must be in (0, 1)")
        if self.method not in (OCCURRENCES, TIMESLICES):
            raise ValueError(f"{self.id}: method must be occurrences or timeslices")
        if bool(self.bad) == bool(self.total):
            raise ValueError(f"{self.id}: give exactly one of bad or total selectors")

    @property
    def budget(self) -> float:
        return 1.0 - self.objective

    @property
    def minute_bad_ratio(self) -> float:
        return self.onset_ratio or min(0.5, 10 * self.budget)


# ---------------------------------------------------------------- counters -> per-minute increases


def increases(series: Series) -> tuple[list[Optional[float]], list[int]]:
    """Per-minute increase of a cumulative counter, with reset and gap handling.

    Returns (increase per point, indices where a reset was detected). A gauge is returned as is."""
    vals = series.values
    if series.kind == "gauge":
        return [None if v is None else float(v) for v in vals], []
    out: list[Optional[float]] = [None] * len(vals)
    resets: list[int] = []
    last: Optional[float] = None
    for i, v in enumerate(vals):
        if v is None:
            continue  # no sample: no data for this minute
        if last is not None:
            if v < last:  # counter reset: the process restarted from zero
                resets.append(i)
                out[i] = float(v)
            else:
                out[i] = float(v - last)  # after a gap this carries the gap's traffic exactly once
        last = v
    return out, resets


def _sum(arrays: list[list[Optional[float]]], n: int) -> list[Optional[float]]:
    out: list[Optional[float]] = [0.0] * n
    for arr in arrays:
        for i, v in enumerate(arr):
            if out[i] is None:
                continue
            out[i] = None if v is None else out[i] + v
    return out


@dataclass
class SliData:
    spec: SliSpec
    grid: Grid
    good: list[Optional[float]]
    bad: list[Optional[float]]
    resets: list[dict]
    absent: list[str]  # selectors that matched no series
    queries: list[dict]

    def total(self, i: int) -> Optional[float]:
        g, b = self.good[i], self.bad[i]
        return None if g is None or b is None else g + b


def load_sli(spec: SliSpec, metrics: MetricsQuery, budget: Optional[QueryBudget] = None) -> SliData:
    grid = metrics.grid()
    n = grid.points
    resets: list[dict] = []
    absent: list[str] = []
    queries: list[dict] = []

    def collect(selectors: tuple[Selector, ...]) -> list[Optional[float]]:
        arrays = []
        for sel in selectors:
            res = budget.run(f"sli:{spec.id}", metrics.select, sel) if budget else metrics.select(sel)
            queries.append({"query": res.query, "backend": res.backend, "link": res.link, "series": len(res.items)})
            if not res.items:
                absent.append(sel.text())
            for s in res.items:
                inc, rs = increases(s)
                arrays.append(inc)
                resets.extend([{"series": f"{s.name}{dict(s.labels)}", "index": i, "at": grid.at(i).isoformat()}
                           for i in rs])
        return _sum(arrays, n)

    good = collect(spec.good)
    if spec.bad:
        bad = collect(spec.bad)
    else:
        total = collect(spec.total)
        bad = [None if t is None or g is None else max(0.0, t - g) for t, g in zip(total, good, strict=False)]
        good = [None if t is None or g is None else min(g, t) for t, g in zip(total, good, strict=False)]
    # a minute is "no data" for the indicator if any contributing series had no sample
    for i in range(n):
        if good[i] is None or bad[i] is None:
            good[i] = bad[i] = None
    return SliData(spec, grid, good, bad, resets, absent, queries)


# ---------------------------------------------------------------- windows


class _Prefix:
    def __init__(self, values: list[Optional[float]]):
        self.sum = [0.0]
        self.cnt = [0]
        for v in values:
            self.sum.append(self.sum[-1] + (v or 0.0))
            self.cnt.append(self.cnt[-1] + (v is not None))

    def window(self, end: int, minutes: int) -> tuple[float, int]:
        a, b = max(0, end - minutes + 1), end + 1
        return self.sum[b] - self.sum[a], self.cnt[b] - self.cnt[a]


@dataclass
class Evaluator:
    """Window arithmetic for one indicator, both budgeting methods."""

    data: SliData
    _g: _Prefix = field(init=False)
    _b: _Prefix = field(init=False)
    _slice_bad: _Prefix = field(init=False)

    def __post_init__(self) -> None:
        d = self.data
        self._g, self._b = _Prefix(d.good), _Prefix(d.bad)
        slices: list[Optional[float]] = []
        for i in range(d.grid.points):
            t = d.total(i)
            slices.append(None if not t else float(d.good[i] / t < d.spec.slice_good_ratio))
        self._slice_bad = _Prefix(slices)

    def minute_ratio(self, i: int) -> Optional[float]:
        t = self.data.total(i)
        return None if not t else self.data.bad[i] / t

    def minute_bad(self, i: int) -> Optional[bool]:
        spec = self.data.spec
        if spec.method == TIMESLICES:
            t = self.data.total(i)
            return None if not t else self.data.good[i] / t < spec.slice_good_ratio
        r = self.minute_ratio(i)
        return None if r is None else r > spec.minute_bad_ratio

    def window(self, end: int, minutes: int, method: Optional[str] = None) -> dict:
        spec = self.data.spec
        method = method or spec.method
        g, n = self._g.window(end, minutes)
        b, _ = self._b.window(end, minutes)
        events = g + b
        out: dict[str, Any] = {"minutes": minutes, "data_minutes": n, "events": round(events)}
        if n < max(1, minutes // 2) or events <= 0:
            out.update(burn=None, ratio=None, state="no_data")
            return out
        if method == TIMESLICES:
            bad_slices, slices = self._slice_bad.window(end, minutes)
            ratio = bad_slices / slices if slices else 0.0
            out.update(bad_slices=int(bad_slices), slices=slices)
        else:
            ratio = b / events
            out.update(bad=round(b))
        out.update(ratio=round(ratio, 6), burn=round(ratio / spec.budget, 3), state="ok")
        if spec.min_events and events < spec.min_events:
            out["state"] = "guarded"
        return out

    def tiers(self, end: int, ladder: tuple[BurnTier, ...]) -> list[dict]:
        rows = []
        for t in ladder:
            lw = self.window(end, int(t.long_seconds // 60))
            sw = self.window(end, int(t.short_seconds // 60))
            guarded = "guarded" in (lw["state"], sw["state"])  # both windows need enough events
            fires = (not guarded and lw["burn"] is not None and sw["burn"] is not None
                     and lw["burn"] >= t.factor and sw["burn"] >= t.factor)
            reason = ""
            if guarded:
                reason = (f"low-traffic guard: {lw['events']} events in {lw['minutes']} min and {sw['events']} in "
                          f"{sw['minutes']} min; a window with fewer than {self.data.spec.min_events} is not paged "
                          f"(recorded, ticket only)")
            elif lw["burn"] is None or sw["burn"] is None:
                reason = "no data in a window"
            rows.append({"tier": t.tier, "factor": t.factor, "long": lw, "short": sw, "fires": fires,
                         "guarded": guarded, "reason": reason, "action": t.action})
        return rows


# ---------------------------------------------------------------- full evaluation


def _episodes(flags: list[bool], grid: Grid) -> list[dict]:
    eps, start = [], None
    for i, f in enumerate(flags + [False]):
        if f and start is None:
            start = i
        elif not f and start is not None:
            eps.append({"start": grid.at(start).isoformat(), "start_index": start,
                        "cleared": grid.at(i).isoformat() if i < len(flags) else None,
                        "end_index": i, "minutes": i - start, "open": i >= len(flags)})
            start = None
    return eps


def onset_index(ev: Evaluator, episode_start: int, max_back: int = 360) -> int:
    """Earliest minute of the run of bad minutes that led into an alert (allows 2-minute holes)."""
    i, onset, holes = episode_start, episode_start, 0
    while i >= 0 and episode_start - i <= max_back:
        bad = ev.minute_bad(i)
        if bad:
            onset, holes = i, 0
        elif bad is False:
            holes += 1
            if holes > 2:
                break
        i -= 1
    return onset


def evaluate(spec: SliSpec, metrics: MetricsQuery, ladder: tuple[BurnTier, ...],
             at: Optional[int] = None, budget: Optional[QueryBudget] = None) -> dict:
    data = load_sli(spec, metrics, budget)
    ev = Evaluator(data)
    grid = data.grid
    end = grid.points - 1 if at is None else at
    tiers_now = ev.tiers(end, ladder)

    # timeline: when each tier fired and cleared over the 72 h
    firing = {t.tier: [] for t in ladder}
    for i in range(grid.points):
        for row in ev.tiers(i, ladder):
            firing[row["tier"]].append(row["fires"])
    timeline = {str(k): _episodes(v, grid) for k, v in firing.items()}
    any_fire = [any(firing[t.tier][i] for t in ladder) for i in range(grid.points)]
    page_episodes = _episodes(any_fire, grid)

    # no-data alert: the indicator has no sample (index 0 has no previous sample by definition)
    gaps = _episodes([i > 0 and data.good[i] is None for i in range(grid.points)], grid)
    no_data = [{**g, "alert": "no-data", "fired": g["start"], "cleared": g["cleared"]} for g in gaps]

    last = page_episodes[-1] if page_episodes else None
    onset = None
    if last:
        oi = onset_index(ev, last["start_index"])
        onset = {"index": oi, "at": grid.at(oi).isoformat(), "alert_at": last["start"]}
    first_bad = next((i for i in range(max(0, end - 360), end + 1) if ev.minute_bad(i)), None)

    full = grid.points
    budget_both = {}
    for method in (OCCURRENCES, TIMESLICES):
        w = ev.window(end, full, method)
        budget_both[method] = {"consumed": None if w["burn"] is None else round(w["burn"] * w["minutes"] / full, 4),
                               "ratio": w["ratio"], "events": w["events"],
                               **({"bad_slices": w.get("bad_slices"), "slices": w.get("slices")}
                                  if method == TIMESLICES else {"bad": w.get("bad")})}
    hour = ev.window(end, 60)
    return {
        "id": spec.id, "service": spec.service, "kind": spec.kind, "description": spec.description,
        "objective": spec.objective, "method": spec.method, "min_events": spec.min_events,
        "evaluated_at": grid.at(end).isoformat(),
        "tiers": tiers_now, "firing": [r["tier"] for r in tiers_now if r["fires"]],
        "guarded": any(r["guarded"] for r in tiers_now),
        "last_hour": hour,
        "timeline": timeline, "page_episodes": page_episodes, "no_data": no_data,
        "onset": onset,
        "first_bad_minute": None if first_bad is None else grid.at(first_bad).isoformat(),
        "budget": {"window": f"{full // 60}h", "configured": spec.method, **budget_both},
        "counter_resets": data.resets, "absent_selectors": data.absent, "queries": data.queries,
    }


def sli_families(specs: tuple[SliSpec, ...]) -> tuple[str, ...]:
    """The metric names the indicators measure. The reset/gap scan covers every series of these
    families (labels ignored), not every name the backend holds: a live Prometheus also stores its
    own and the Collector's metrics, and scanning those would spend the R9 query budget on noise."""
    names: list[str] = []
    for spec in specs:
        for sel in (*spec.good, *spec.bad, *spec.total):
            if sel.name not in names:
                names.append(sel.name)
    return tuple(names)


def scan_counters(metrics: MetricsQuery, names: tuple[str, ...] = (), budget: Optional[QueryBudget] = None) -> dict:
    """Every counter series checked for resets and gaps, so a restart or a scrape gap is visible even
    where the indicator's own selectors exclude the series (a per-pod breakdown, say)."""
    grid = metrics.grid()
    resets, gaps = [], []
    for name in names or metrics.names():
        sel = Selector(name)
        res = budget.run(f"scan:{name}", metrics.select, sel) if budget else metrics.select(sel)
        for s in res.items:
            if s.kind != "counter":
                continue
            inc, rs = increases(s)
            for i in rs:
                before = next((v for v in reversed(s.values[:i]) if v is not None), None)
                resets.append({"series": s.name, "labels": dict(sorted(s.labels.items())), "at": grid.at(i).isoformat(),
                               "before": before, "after": s.values[i],
                               "counted_increase": inc[i], "note": "counter reset: increase taken as the new value"})
            missing = [i for i in range(1, len(s.values)) if s.values[i] is None]
            if missing:
                gaps.append({"series": s.name, "labels": dict(sorted(s.labels.items())),
                             "from": grid.at(missing[0]).isoformat(),
                             "points": len(missing)})
    order = lambda r: (r.get("at") or r.get("from"), r["series"], sorted(r["labels"].items()))  # noqa: E731
    resets.sort(key=order)
    gaps.sort(key=order)  # backend series order is arbitrary: the first five must not depend on it
    return {"resets": resets, "gap_series": len(gaps), "gaps": gaps[:5]}


def evaluate_all(specs: tuple[SliSpec, ...], metrics: MetricsQuery, ladder: tuple[BurnTier, ...],
                 budget: Optional[QueryBudget] = None) -> dict:
    results = [evaluate(s, metrics, ladder, budget=budget) for s in specs]
    by_kind: dict[str, list[dict]] = {}
    for r in results:
        by_kind.setdefault(r["kind"], []).append(r)
    findings: list[str] = []
    paging = [r for r in results if r["firing"]]
    for r in paging:
        findings.append(f"{r['id']} pages: tiers {r['firing']} ({r['method']})")
    for r in results:
        if r["guarded"]:
            findings.append(f"{r['id']}: low-traffic guard held the page ({r['last_hour']['events']} events in 1h)")
    agg = next((r for r in by_kind.get("availability", [])), None)
    for r in by_kind.get("merchant", []):
        lh = r["last_hour"]
        if lh["ratio"] is not None and lh["ratio"] >= 0.5 and agg and not agg["firing"]:
            findings.append(f"{r['id']}: {lh['ratio']:.0%} failure for this merchant inside a healthy aggregate "
                            f"({agg['id']} not paging)")
    # sequence of first bad minutes: e.g. latency (queueing) before the first 503
    seq = sorted(((r["first_bad_minute"], r["id"], r["kind"]) for r in results
                  if r["first_bad_minute"] and r["kind"] in ("availability", "latency")))
    lead = None
    lat = next((s for s in seq if s[2] == "latency"), None)
    avail = next((s for s in seq if s[2] == "availability"), None)
    if lat and avail and lat[0] < avail[0]:
        lead = (datetime.fromisoformat(avail[0]) - datetime.fromisoformat(lat[0])).total_seconds() / 60
        findings.append(f"queueing shows on latency at {lat[0]}, {lead:.0f} min before the first 5xx at {avail[0]}")
    for r in results:
        for g in r["no_data"]:
            findings.append(f"{r['id']}: no-data alert fired {g['fired']}, cleared {g['cleared']} "
                            f"({g['minutes']} min scrape gap; not counted as good or bad)")
            break
    counters = scan_counters(metrics, sli_families(specs), budget=budget)
    for r in counters["resets"]:
        findings.append(f"counter reset on {r['labels']} at {r['at']} ({r['before']:g} -> {r['after']:g}); "
                        f"counted as +{r['counted_increase']:.0f}, never negative")
    for r in results:
        b = r["budget"]
        if b["occurrences"]["consumed"] is not None and b["timeslices"]["consumed"] is not None:
            r["budget"]["comparison"] = (
                f"occurrences {b['occurrences']['consumed']:.2f} vs timeslices {b['timeslices']['consumed']:.2f} "
                f"of the {b['window']} budget; configured: {r['method']}")
    return {"slis": results, "findings": findings, "latency_lead_minutes": lead,
            "paging": [r["id"] for r in paging], "counters": counters}


# ---------------------------------------------------------------- export


def _dur(minutes: int) -> str:
    if minutes % 1440 == 0:
        return f"{minutes // 1440}d"
    if minutes % 60 == 0:
        return f"{minutes // 60}h"
    return f"{minutes}m"


def _sum_expr(selectors: tuple[Selector, ...], w: str) -> str:
    parts = [f"(sum(rate({s.text()}[{w}])) or vector(0))" for s in selectors]
    return parts[0] if len(parts) == 1 else "(" + " + ".join(parts) + ")"


def _ratio_exprs(spec: SliSpec, w: str) -> tuple[str, str]:
    good = _sum_expr(spec.good, w)
    if spec.total:
        total = _sum_expr(spec.total, w)
        return f"({total} - {good})", total
    bad = _sum_expr(spec.bad, w)
    return bad, f"({good} + {bad})"


def prometheus_rules(specs: tuple[SliSpec, ...], ladder: tuple[BurnTier, ...]) -> dict:
    """Prometheus recording and alerting rules equivalent to this evaluator (multiwindow, multi-burn-rate)."""
    windows = sorted({int(t.long_seconds // 60) for t in ladder} | {int(t.short_seconds // 60) for t in ladder})
    groups = []
    for s in specs:
        rid = s.id.replace("-", "_").replace(".", "_")  # metric names allow [a-zA-Z0-9_:]
        rec, alerts = [], []
        if s.method == TIMESLICES:
            bad1, tot1 = _ratio_exprs(s, "1m")
            rec.append({"record": f"slo:{rid}:slice_bad:1m",
                        "expr": f"(1 - {bad1} / {tot1}) < bool {s.slice_good_ratio}"})
        for m in windows:
            w = _dur(m)
            if s.method == TIMESLICES:
                expr = f"avg_over_time(slo:{rid}:slice_bad:1m[{w}])"
            else:
                bad, tot = _ratio_exprs(s, w)
                expr = f"{bad} / {tot}"
            rec.append({"record": f"slo:{rid}:error_ratio:{w}", "expr": expr})
        guard_sel = (s.total or s.good)[0]
        for t in ladder:
            lw, sw = _dur(int(t.long_seconds // 60)), _dur(int(t.short_seconds // 60))
            thr = t.factor * s.budget
            expr = f"slo:{rid}:error_ratio:{lw} > {thr:.6g} and slo:{rid}:error_ratio:{sw} > {thr:.6g}"
            if s.min_events:
                expr += f" and on() sum(increase({guard_sel.text()}[{lw}])) >= {s.min_events}"
            alerts.append({"alert": f"SLOBurn_{s.id}_tier{t.tier}", "expr": expr,
                           "labels": {"severity": t.action, "slo": s.id, "tier": str(t.tier)},
                           "annotations": {"summary": f"{s.id} burning {t.factor}x over {lw} and {sw}"}})
        alerts.append({"alert": f"SLONoData_{s.id}", "expr": f"absent_over_time({guard_sel.text()}[2m])",
                       "for": "1m", "labels": {"severity": "ticket", "slo": s.id},
                       "annotations": {"summary": f"{s.id}: no samples (scrape gap); budget not charged"}})
        groups.append({"name": f"slo-{s.id}", "interval": "1m", "rules": rec + alerts})
    return {"groups": groups}


def openslo(specs: tuple[SliSpec, ...], ladder: tuple[BurnTier, ...], window: str = "3d") -> list[dict]:
    docs = []
    for s in specs:
        bad, tot = _ratio_exprs(s, "1m")
        good_q = _sum_expr(s.good, "1m")
        objective: dict[str, Any] = {"displayName": s.description, "target": s.objective}
        if s.method == TIMESLICES:
            objective.update(timeSliceTarget=s.slice_good_ratio, timeSliceWindow="1m")
        docs.append({
            "apiVersion": "openslo/v1", "kind": "SLO",
            "metadata": {"name": s.id, "displayName": s.description},
            "spec": {
                "service": s.service, "description": s.description,
                "indicator": {"metadata": {"name": f"{s.id}-sli"}, "spec": {"ratioMetric": {
                    "counter": True,
                    "good": {"metricSource": {"type": "Prometheus", "spec": {"query": good_q}}},
                    "total": {"metricSource": {"type": "Prometheus", "spec": {"query": tot}}}}}},
                "timeWindow": [{"duration": window, "isRolling": True}],
                "budgetingMethod": "Timeslices" if s.method == TIMESLICES else "Occurrences",
                "objectives": [objective],
                "alertPolicies": [{"kind": "AlertPolicy", "metadata": {"name": f"{s.id}-tier{t.tier}"},
                                   "spec": {"alertWhenBreaching": True, "conditions": [{
                                       "kind": "AlertCondition", "metadata": {"name": f"burn-{t.factor}x"},
                                       "spec": {"severity": t.action, "condition": {
                                           "kind": "burnrate", "op": "gte", "threshold": t.factor,
                                           "lookbackWindow": _dur(int(t.long_seconds // 60)),
                                           "alertAfter": _dur(int(t.short_seconds // 60))}}}]}}
                                  for t in ladder]}})
    return docs
