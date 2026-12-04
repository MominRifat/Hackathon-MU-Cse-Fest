"""R9 Correlate: retrieve evidence by query and join the three signals; report every failed join as a gap.

Joins tried, in order of strength: trace_id (log <-> span), x-request-id, exemplars (metric -> trace)
and normalised labels (span server.address / upstream_cluster <-> metric destination_service).
A CLIENT span whose parent was lost (broken traceparent) is still evidence - its response_flags say
what the caller's proxy did - and a failing CLIENT span with no SERVER span from the callee says the
request never arrived. Pipeline faults (R7) are detected from the data itself: orphan CLIENT spans,
partial traces (a split tail sampler), metrics without exemplars. The query load is bounded.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any

from chabagan.core.mechanism import service_of_cluster
from chabagan.core.resilience import BackendUnavailable
from chabagan.core.telemetry import QueryBudget, QueryBudgetExceeded, QueryResult, Selector, SpanRec, TelemetryPorts

REQUEST_ID_KEYS = ("x-request-id", "http.request.header.x-request-id", "request_id", "x_request_id",
                   "guid:x-request-id")
ALERT_MARKERS = ("ALERT firing", "alertname")


def span_id(s: SpanRec) -> str:
    return f"SPN-{s.trace_id[:8]}-{s.span_id[:4]}"


def _span_record(s: SpanRec) -> dict:
    return {"id": span_id(s), "trace_id": s.trace_id, "service": s.service, "kind": s.kind, "name": s.name,
            "status_code": s.status_code, "error": s.error, "duration_ms": round(s.duration_ms, 1),
            "parent": s.parent_id or None, "flags": s.attrs.get("response_flags"),
            "peer": s.attrs.get("server.address") or service_of_cluster(s.attrs.get("upstream_cluster", "")),
            "route": s.attrs.get("http.route"), "at": s.start.isoformat()}


def correlate(ports: TelemetryPorts, start: datetime, end: datetime, budget: QueryBudget,
              max_traces: int = 12, slow_ms: float = 300.0, error_metric: str = "istio_requests_total") -> dict:
    gaps: list[dict] = []
    evidence: list[dict] = []
    faults: dict[str, Any] = {}

    def gap(kind: str, detail: str, **extra) -> None:
        gaps.append({"join": kind, "detail": detail, **extra})

    def ask(label: str, call, *args, **kwargs):
        """Every backend call goes through the query budget; a refused call becomes a gap, not a crash."""
        try:
            return budget.run(label, call, *args, **kwargs)
        except QueryBudgetExceeded as exc:
            gap("budget", str(exc))
            return None
        except BackendUnavailable as exc:
            gap("backend", f"{label}: {exc} (degraded: this join is skipped)")
            return None

    def trace_link(tid: str) -> tuple[str, str]:
        r = ask("trace-by-id", ports.traces.trace, tid)
        return (r.query, r.link) if r else (f"trace:{tid}", "")

    empty = QueryResult("none", "", ())
    spans_q = ask("spans", ports.traces.search, start, end) or empty
    logs_q = ask("logs", ports.logs.search, start, end) or empty
    spans: list[SpanRec] = list(spans_q.items)
    logs = list(logs_q.items)

    if not spans and spans_q.backend != "none":
        gap("traces", f"no spans between {start.isoformat()} and {end.isoformat()}: traces sampled out or not "
                      f"ingested", query=spans_q.query, link=spans_q.link)

    by_trace: dict[str, list[SpanRec]] = defaultdict(list)
    for s in spans:
        by_trace[s.trace_id].append(s)

    # ---- orphan CLIENT spans and partial traces (R7 faults: broken traceparent, split tail sampler)
    orphans, partial, never_arrived = [], [], []
    for group in by_trace.values():
        ids = {s.span_id for s in group}
        for s in group:
            if s.kind == "CLIENT" and not s.parent_id:
                orphans.append(s)
            elif s.parent_id and s.parent_id not in ids:
                partial.append(s)
        for s in group:
            if s.kind == "CLIENT" and s.error:
                peer = s.attrs.get("server.address") or service_of_cluster(s.attrs.get("upstream_cluster", ""))
                served = [c for c in group if c.parent_id == s.span_id and c.kind == "SERVER"
                          and (c.service == peer or c.service.startswith(peer))]
                if not served or all(c.service.endswith("-waypoint") for c in served):
                    never_arrived.append((s, peer, served))
    for s in orphans:
        tq, tl = trace_link(s.trace_id)
        evidence.append({**_span_record(s), "source": "trace", "query": tq, "link": tl,
                         "finding": "orphan CLIENT span: traceparent lost (broken propagation); still evidence: "
                                    f"flags={s.attrs.get('response_flags')} status={s.status_code}"})
    faults["broken_traceparent"] = {"detected": bool(orphans), "spans": [span_id(s) for s in orphans]}
    faults["partial_traces"] = {"detected": bool(partial), "spans": [span_id(s) for s in partial[:10]],
                                "note": "spans whose parent is missing from the trace: a split tail sampler "
                                        "(each replica kept half a trace) or late spans" if partial else ""}
    for s, peer, served in never_arrived[:5]:
        via = f" (only {served[0].service} answered)" if served else ""
        tq, tl = trace_link(s.trace_id)
        evidence.append({**_span_record(s), "source": "trace", "query": tq, "link": tl,
                         "finding": f"no {peer} SERVER span{via}: the request never reached {peer}; the caller's "
                                    f"proxy answered {s.status_code} {s.attrs.get('response_flags', '')}".strip()})

    # ---- slow and failing SERVER spans by route (blast radius for latency)
    routes: dict[str, dict] = {}
    for s in spans:
        if s.kind == "SERVER" and s.attrs.get("http.route"):
            r = routes.setdefault(s.attrs["http.route"], {"service": s.service, "spans": 0, "slow": 0, "errors": 0,
                                                           "max_ms": 0.0})
            r["spans"] += 1
            r["slow"] += s.duration_ms > slow_ms
            r["errors"] += bool(s.error)
            r["max_ms"] = max(r["max_ms"], round(s.duration_ms, 1))

    # ---- log <-> trace by trace_id
    joined, unjoined_ids, no_tid = 0, [], []
    looked = 0
    for lg in logs:
        if not lg.trace_id:
            no_tid.append(lg)
            continue
        group = by_trace.get(lg.trace_id)
        if group is None and looked < max_traces:
            looked += 1
            r = ask("trace-by-id", ports.traces.trace, lg.trace_id)
            group = list(r.items) if r and r.items else None
        if group:
            joined += 1
            if joined <= 4:
                evidence.append({"id": lg.id, "source": "log", "service": lg.service, "at": lg.time.isoformat(),
                                 "body": lg.body[:240], "trace_id": lg.trace_id,
                                 "joined_spans": [span_id(s) for s in group][:4], "join": "trace_id",
                                 "query": logs_q.query + f' | trace_id="{lg.trace_id}"', "link": logs_q.link})
        else:
            unjoined_ids.append(lg.id)
    alerts = [lg for lg in logs if any(m in lg.body for m in ALERT_MARKERS[:1]) or "alertname" in lg.attrs]
    plain = [lg for lg in no_tid if lg not in alerts]
    if unjoined_ids:
        gap("trace_id", f"{len(unjoined_ids)} log line(s) carry a trace_id with no trace in the store (sampled out)",
            logs=unjoined_ids[:8])
    for lg in plain:
        gap("trace_id", f"{lg.id} ({lg.service}) has no trace_id: joined by service and time only",
            logs=[lg.id])
        evidence.append({"id": lg.id, "source": "log", "service": lg.service, "at": lg.time.isoformat(),
                         "body": lg.body[:240], "attrs": dict(lg.attrs), "join": "service+time",
                         "query": logs_q.query, "link": logs_q.link})

    # ---- x-request-id
    has_rid = any(k in lg.attrs for lg in logs for k in REQUEST_ID_KEYS) or any(
        k in s.attrs for s in spans for k in REQUEST_ID_KEYS)
    if not has_rid:
        gap("x-request-id", "no x-request-id on any log line or span: join unavailable (add it to the access-log "
                            "format and as a span attribute)")

    # ---- exemplars on the error counters
    err = ask("exemplars", ports.metrics.select, Selector.parse(f'{error_metric}{{response_code=~"5.."}}'))
    if err is not None:
        ex = [e for s in err.items for e in s.exemplars]
        faults["exemplars"] = {"present": bool(ex), "series": len(err.items)}
        if not ex:
            gap("exemplars", f"no exemplars on {len(err.items)} error series: dropped (Prometheus exemplar storage "
                             f"disabled) - metric -> trace join unavailable", query=err.query)
        else:
            evidence.append({"id": "EXM-1", "source": "exemplar", "trace_ids": [e.get("trace_id") for e in ex][:5],
                             "join": "exemplar", "query": err.query})

    # ---- normalised labels: span peer <-> metric destination_service
    peers = Counter(_span_record(s)["peer"] for s in spans if s.kind == "CLIENT" and s.error)
    label_join = [{"span_peer": p, "metric_label": f'destination_service="{p}"', "spans": n} for p, n in peers.items()
                  if p]

    # ---- alert storm grouping (O): many alerts within minutes become one incident
    alert_group = None
    if alerts:
        alerts.sort(key=lambda a: a.time)
        first, last = alerts[0].time, alerts[-1].time
        services = sorted({a.service for a in alerts})
        alert_group = {"alerts": len(alerts), "services": services, "first": first.isoformat(),
                       "last": last.isoformat(), "spread_seconds": (last - first).total_seconds(),
                       "grouped_into": "one incident",
                       "reason": f"{len(alerts)} alerts from {len(services)} services within "
                                 f"{max(1, round((last - first).total_seconds() / 60))} min: symptoms of one cause, "
                                 f"not {len(services)} incidents"}

    faults["collector_outage"] = _telemetry_holes(spans, logs, start, end)
    return {"evidence": evidence, "gaps": gaps, "faults": faults, "alerts": alert_group, "routes": routes,
            "label_join": label_join, "joins": {"trace_id": joined, "log_lines": len(logs), "spans": len(spans)},
            "query_budget": budget.record()}


def _telemetry_holes(spans: list[SpanRec], logs: list, start: datetime, end: datetime,
                     threshold: timedelta = timedelta(seconds=90)) -> dict:
    """A silence of 90 s or more in an otherwise busy stream: a Collector outage is labelled, not guessed at."""
    times = sorted([s.start for s in spans] + [lg.time for lg in logs])
    if len(times) < 20:
        return {"detected": False, "note": "too few records to judge pipeline continuity"}
    holes = [(a, b) for a, b in zip(times, times[1:], strict=False) if b - a >= threshold]
    busy = len(times) / max(1.0, (end - start).total_seconds() / 60)
    return {"detected": bool(holes) and busy > 5, "holes": [(a.isoformat(), b.isoformat()) for a, b in holes[:3]]}
