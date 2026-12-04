"""R10: classify every 5xx/429 by response_flags x reporter, then name the mechanism.

Mesh mechanics (statement Section 17 items 2, 3, 7):
  * 503 UO at the caller (reporter=source) with no 5xx at the destination: the caller's own
    circuit breaker rejected the request. upstream_rq_pending_overflow counts those 503s
    (http1MaxPendingRequests); upstream_cx_overflow alone only queues (maxConnections);
    upstream_rq_active_overflow is the HTTP/2 active-request limit (http2MaxRequests).
    In sidecar mode the breaker is per caller pod; in ambient mode it sits at the destination's
    shared waypoint, so every caller fails and scaling callers does not help.
  * 503 UH with ejections_active > 0: outlier detection ejected every host (no healthy upstream).
    Ejections with no 503 and slower requests: a partial ejection.
  * 503 with flag "-" at BOTH reporters: the upstream application returned 503 itself; the mesh
    configuration is exonerated.
  * 504 UT: a route timeout; URX: retries exhausted; 429/RL: rate limited.
  * no 5xx but latency burning: a gray failure.
A stat the proxyStatsMatcher does not collect is "unavailable", never "zero".
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from chabagan.core.slo72 import increases
from chabagan.core.telemetry import Grid, MeshContext, MetricsQuery, QueryBudget, Selector

POOL = "trafficPolicy.connectionPool."
OUTLIER = "trafficPolicy.outlierDetection."
F_PENDING = POOL + "http.http1MaxPendingRequests"
F_MAXCONN = POOL + "tcp.maxConnections"
F_H2 = POOL + "http.http2MaxRequests"
F_EJECT_MAX = OUTLIER + "maxEjectionPercent"
STATS = ("envoy_cluster_upstream_cx_overflow", "envoy_cluster_upstream_rq_pending_overflow",
         "envoy_cluster_upstream_rq_active_overflow", "envoy_cluster_outlier_detection_ejections_active")
SATURATION = re.compile(r"pool exhausted|too many connections|connection pool|max_connections|"
                        r"remaining connection slots|timeout acquiring|deadlock|saturat", re.I)


def service_of_cluster(cluster: str) -> str:
    """outbound|8080||ledger-service.payments.svc.cluster.local -> ledger-service (label normalisation)."""
    host = cluster.split("|")[-1] if "|" in cluster else cluster
    return host.split(".")[0] if host else ""


@dataclass
class ErrorRow:
    reporter: str
    source: str
    destination: str
    code: str
    flags: str
    count: float
    baseline: float
    first: Optional[str]
    last: Optional[str]
    query: str

    def record(self) -> dict:
        return {"reporter": self.reporter, "source": self.source, "destination": self.destination,
                "code": self.code, "flags": self.flags, "count": round(self.count),
                "baseline": round(self.baseline), "first": self.first, "last": self.last, "query": self.query}


@dataclass
class Mechanism:
    id: str
    summary: str
    destination: str
    where: str
    exact_fields: tuple[str, ...] = ()
    contributing_fields: tuple[str, ...] = ()
    family: str = ""
    mesh_exonerated: bool = False
    evidence: list[str] = field(default_factory=list)
    unavailable: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    first: Optional[str] = None

    def record(self) -> dict:
        return {"id": self.id, "summary": self.summary, "destination": self.destination, "where": self.where,
                "exact_fields": list(self.exact_fields), "contributing_fields": list(self.contributing_fields),
                "family": self.family, "mesh_exonerated": self.mesh_exonerated, "evidence": self.evidence,
                "unavailable": self.unavailable, "notes": self.notes, "first": self.first}


def _window_sum(inc: list[Optional[float]], a: int, b: int) -> float:
    return sum(v for v in inc[a:b + 1] if v is not None)


def error_table(metrics: MetricsQuery, start: int, end: int, budget: Optional[QueryBudget] = None,
                metric: str = "istio_requests_total") -> list[ErrorRow]:
    """Every 5xx/429 series, by reporter x flags, counted in [start, end] against an equal window before."""
    grid = metrics.grid()
    sel = Selector.parse(f'{metric}{{response_code=~"5..|429",pod="",route=""}}')
    res = budget.run("errors-by-flags", metrics.select, sel) if budget else metrics.select(sel)
    rows = []
    span = end - start + 1
    for s in res.items:
        inc, _ = increases(s)
        count = _window_sum(inc, start, end)
        base = _window_sum(inc, max(0, start - span), start - 1)
        hits = [i for i in range(start, end + 1) if inc[i]]
        lab = s.labels
        rows.append(ErrorRow(lab.get("reporter", ""), lab.get("source_workload", ""),
                             lab.get("destination_service", ""), lab.get("response_code", ""),
                             lab.get("response_flags", "-") or "-", count, base,
                             grid.at(hits[0]).isoformat() if hits else None,
                             grid.at(hits[-1]).isoformat() if hits else None, res.query))
    rows.sort(key=lambda r: -r.count)
    return rows


def envoy_stats(metrics: MetricsQuery, ctx: MeshContext, start: int, end: int,
                budget: Optional[QueryBudget] = None) -> dict[str, dict]:
    out = {}
    for name in STATS:
        collected = ctx.stat_collected(name)
        res = budget.run(f"stat:{name}", metrics.select, Selector(name)) if budget else metrics.select(Selector(name))
        total, peak, workloads, cl = 0.0, 0.0, set(), ""
        for s in res.items:
            inc, _ = increases(s)
            if s.kind == "gauge":
                peak = max([peak] + [v for v in inc[start:end + 1] if v is not None])
            else:
                total += _window_sum(inc, start, end)
            workloads.add(s.labels.get("workload", ""))
            cl = s.labels.get("cluster", "")
        out[name] = {"in_matcher": collected, "present": bool(res.items), "count": round(total), "peak": peak,
                     "workloads": sorted(w for w in workloads if w), "query": res.query, "link": res.link,
                     "cluster": cl}
    return out


def _new(rows: list[ErrorRow], **match) -> list[ErrorRow]:
    """Rows with errors that are new in the window (well above the previous equal window)."""
    out = []
    for r in rows:
        if all((getattr(r, k) in v) if isinstance(v, tuple) else getattr(r, k) == v for k, v in match.items()):
            if r.count >= 20 and r.count > 3 * max(r.baseline, 1):
                out.append(r)
    return out


def classify(rows: list[ErrorRow], stats: dict[str, dict], ctx: MeshContext, latency_burning: bool,
             dependency_logs: list[dict], slow_services: Optional[list[tuple[str, float]]] = None) -> list[Mechanism]:
    """Mechanisms present in the window, the earliest first. Each one carries its own evidence."""
    found: list[Mechanism] = []
    callers = ("source", "waypoint")
    stat = lambda n: stats.get(n, {})  # noqa: E731

    uo = _new(rows, reporter=callers, flags="UO")
    for dest in sorted({r.destination for r in uo}):
        drows = [r for r in uo if r.destination == dest]
        first_uo = min(r.first for r in drows if r.first)
        dest_5xx = [r for r in _new(rows, reporter="destination", destination=dest) if r.first and r.first <= first_uo]
        if dest_5xx:
            continue  # the upstream answered 5xx from the start too: not a breaker rejection
        waypoint = any(r.reporter == "waypoint" for r in drows) or any(
            w.get("for") == dest for w in ctx.waypoints) and ctx.mesh_mode == "ambient"
        sources = sorted({r.source for r in drows})
        if waypoint:
            wp = next((w for w in ctx.waypoints if w.get("for") == dest), {})
            where = (f"shared waypoint {wp.get('name', dest + '-waypoint')} for {dest} (ambient mode): one pool for "
                     f"every caller ({', '.join(wp.get('callers', sources))}); scaling callers will not help")
        else:
            where = (f"client-side circuit breaker in the {', '.join(sources)} sidecar, enforced per caller pod; "
                     f"the request never reached {dest}")
        active = stat("envoy_cluster_upstream_rq_active_overflow")
        pending = stat("envoy_cluster_upstream_rq_pending_overflow")
        cx = stat("envoy_cluster_upstream_cx_overflow")
        ev = [f"{round(r.count)} x 503 UO at reporter={r.reporter} ({r.source} -> {dest}), none at "
              f"reporter=destination" for r in drows]
        unavailable, notes = [], []
        if active.get("count"):
            mech = Mechanism("pool_overflow_h2", f"HTTP/2 active-request limit to {dest} overflowed (503 UO)", dest,
                             where, (F_H2,), (), POOL)
            ev.append(f"upstream_rq_active_overflow +{active['count']} counts the 503s")
            notes.append(f"protocol {ctx.protocol}: HTTP/2 multiplexes requests over few connections, so "
                         f"tcp.maxConnections is not the binding limit here")
        elif pending.get("count"):
            mech = Mechanism("pool_overflow", f"pending-request queue to {dest} overflowed (503 UO)", dest, where,
                             (F_PENDING,), (F_MAXCONN,), POOL)
            ev.append(f"upstream_rq_pending_overflow +{pending['count']} counts the 503s")
            if cx.get("count"):
                ev.append(f"upstream_cx_overflow +{cx['count']}: the connection limit was queueing requests")
        elif not pending.get("in_matcher"):
            mech = Mechanism("pool_overflow", f"connection pool to {dest} overflowed (503 UO)", dest, where,
                             (F_PENDING,), (F_MAXCONN,), POOL)
            unavailable.append("upstream_rq_pending_overflow is not collected (proxyStatsMatcher excludes it): "
                               "unavailable, not zero; the field is inferred from flag UO")
            if cx.get("count"):
                ev.append(f"upstream_cx_overflow +{cx['count']}: connections were at their limit")
        else:
            mech = Mechanism("pool_overflow", f"connection limit to {dest} reached (503 UO)", dest, where,
                             (F_MAXCONN,), (F_PENDING,), POOL)
            if cx.get("count"):
                ev.append(f"upstream_cx_overflow +{cx['count']}")
        mech.evidence, mech.unavailable, mech.notes = ev, unavailable, notes
        mech.first = min(r.first for r in drows if r.first)
        found.append(mech)

    uh = _new(rows, reporter=callers, flags="UH")
    ej = stat("envoy_cluster_outlier_detection_ejections_active")
    for dest in sorted({r.destination for r in uh}):
        drows = [r for r in uh if r.destination == dest]
        mech = Mechanism("outlier_full", f"outlier detection ejected every {dest} host: 503 UH, no healthy upstream",
                         dest, f"outlier detection in the caller's sidecar for {dest}", (F_EJECT_MAX,), (), OUTLIER)
        mech.evidence = [f"{round(r.count)} x 503 UH at reporter={r.reporter}" for r in drows]
        if ej.get("present"):
            mech.evidence.append(f"ejections_active peaked at {ej['peak']:.0f}")
        mech.first = min(r.first for r in drows if r.first)
        found.append(mech)
    if not uh and ej.get("peak", 0) > 0:
        dest = service_of_cluster(ej.get("cluster", ""))
        mech = Mechanism("outlier_partial", f"outlier detection ejected {ej['peak']:.0f} {dest} host(s); the rest "
                         f"carry the load: slower, no 503", dest, f"outlier detection for {dest}",
                         tuple(OUTLIER + f for f in ("consecutive5xxErrors", "consecutiveGatewayErrors", "interval",
                                                     "baseEjectionTime")), (F_EJECT_MAX,), OUTLIER)
        mech.evidence = [f"ejections_active peaked at {ej['peak']:.0f}; no new 503 UH"] + (
            ["latency indicator burning"] if latency_burning else [])
        found.append(mech)

    app = _new(rows, reporter="source", flags="-")
    for dest in sorted({r.destination for r in app}):
        both = _new(rows, reporter="destination", destination=dest)
        if not both:
            continue
        src = [r for r in app if r.destination == dest]
        mech = Mechanism("upstream_app", f"{dest} returned 503 itself (seen at both reporters, flag '-')", dest,
                         f"inside {dest} or its dependencies; not the mesh", mesh_exonerated=True)
        mech.evidence = [f"{round(r.count)} x 503 '-' at reporter=source and {round(both[0].count)} at "
                         f"reporter=destination" for r in src]
        mech.notes = ["no UO/UH flag: no breaker or ejection produced these 503s, so mesh configuration is "
                      "exonerated"]
        dep = [lg for lg in dependency_logs if lg.get("service") == dest and SATURATION.search(lg.get("body", ""))]
        if dep:
            d = dep[0]
            system = d.get("attrs", {}).get("db.system", "")
            mech.where = f"{dest}'s dependency{(' (' + system + ')') if system else ''}: {d['body']}"
            mech.id = "dependency_saturation"
            mech.summary = f"{dest}'s {system or 'downstream'} pool saturated; {dest} answers 503"
            mech.evidence.append(f"{d['id']}: {d['body']}")
        mech.first = min(r.first for r in src if r.first)
        found.append(mech)

    for flags, mid, text in (("UT", "timeout", "route timeout (504 UT)"), ("URX", "retries_exhausted",
                                                                           "retries exhausted (URX)"),
                             ("RL", "rate_limited", "rate limited (429 RL)")):
        hit = _new(rows, flags=flags)
        if hit:
            mech = Mechanism(mid, text, hit[0].destination, f"{hit[0].reporter} proxy")
            mech.evidence = [f"{round(r.count)} x {r.code} {r.flags} at reporter={r.reporter}" for r in hit]
            mech.first = hit[0].first
            found.append(mech)

    if not found and latency_burning:
        slow = sorted(slow_services or [], key=lambda r: -r[1])
        dest = slow[0][0] if slow else ""
        mech = Mechanism("gray_failure", "latency indicator burning with no new 5xx: a gray failure (slow hosts, "
                         "probes green)" + (f"; slowest: {dest}" if dest else ""), dest,
                         f"some {dest or 'upstream'} hosts are slow while health checks pass")
        mech.evidence = [f"{svc} spans up to {ms:.0f} ms" for svc, ms in slow[:3]]
        mech.notes = ["availability is not burning: requests succeed, slowly; blast radius is the slow routes"]
        found.append(mech)
    found.sort(key=lambda m: m.first or "9999")
    return found
