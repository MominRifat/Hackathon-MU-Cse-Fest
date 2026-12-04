"""The eight-stage chain as Pipes and Filters (statement Part II, Section 19):
Collect -> Observe -> Correlate -> Attribute -> Decide -> Remediate -> Verify -> Learn.

Each stage takes the typed context, adds its own typed output and may end the chain with a
recorded reason. Analysis stages (Collect..Decide, Verify) run here over the query ports;
Remediate is the safety-gated incident workflow (IncidentService) and Learn records corrections,
so this pipeline stops at Decide/Verify with what it recommends. Every stage is timed and, when a
tracer is given, emitted as a span (R13: a span per stage).
"""
from __future__ import annotations

import time
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Optional, Protocol

from chabagan.core.actors import DEFAULT_BOT_PATTERNS
from chabagan.core.attribution_adv import attribute, search_changes
from chabagan.core.correlate import correlate
from chabagan.core.failover import failover_records
from chabagan.core.guardrails import scan_input
from chabagan.core.learning import rerank
from chabagan.core.mechanism import classify, envoy_stats, error_table
from chabagan.core.recovery import assess
from chabagan.core.resilience import BackendUnavailable
from chabagan.core.slo import BurnTier
from chabagan.core.slo72 import SliSpec, evaluate_all
from chabagan.core.telemetry import QueryBudget, QueryBudgetExceeded, QueryResult, TelemetryPorts


class Tracer(Protocol):
    """Driven port for the platform's own telemetry (R13); the default records nothing."""

    def span(self, name: str, attributes: dict): ...


@dataclass(frozen=True)
class AnalysisSettings:
    emergency_pattern: str = r"^EMERGENCY-"
    bot_patterns: tuple[str, ...] = DEFAULT_BOT_PATTERNS
    hold_minutes: int = 5
    max_queries: int = 80
    max_items: int = 20000
    lookback_hours: float = 24
    recent_episode_minutes: int = 90


@dataclass
class StageRecord:
    stage: str
    status: str  # ok | degraded | ended | skipped
    duration_ms: float
    summary: str
    reason: str = ""


@dataclass
class Context:
    ports: TelemetryPorts
    slis: tuple[SliSpec, ...]
    ladder: tuple[BurnTier, ...]
    settings: AnalysisSettings
    budget: QueryBudget
    out: dict = field(default_factory=dict)
    degraded: list[str] = field(default_factory=list)
    corrections: tuple = ()


class ChainEnded(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------- stages


def collect(ctx: Context) -> str:
    p, b = ctx.ports, ctx.budget
    grid = p.metrics.grid()
    try:
        names = p.metrics.names()
    except Exception as exc:  # a dead metrics backend ends the chain: nothing can be evaluated
        raise ChainEnded(f"metrics backend unavailable ({exc}); analysis stops in read-only mode") from exc
    signals = {"metrics": {"series_names": len(names), "points": grid.points, "step_seconds": grid.step_seconds,
                           "from": grid.start.isoformat(), "to": grid.end.isoformat()}}
    for label, call in (("traces", lambda: p.traces.search(grid.end - timedelta(hours=1), grid.end)),
                        ("logs", lambda: p.logs.search(grid.end - timedelta(hours=1), grid.end))):
        try:
            r = b.run(f"collect:{label}", call)
            signals[label] = {"last_hour": len(r.items), "query": r.query}
        except Exception as exc:
            ctx.degraded.append(f"{label} backend unavailable: {exc}")
            signals[label] = {"unavailable": str(exc)}
    signals["change_sources"] = list(p.changes.sources())
    signals["context"] = {"mesh_mode": p.context.mesh_mode, "protocol": p.context.protocol,
                          "controllers": list(p.context.controllers), "stats_inclusions": list(
                              p.context.stats_inclusions), "waypoints": list(p.context.waypoints),
                          "sync_windows": list(p.context.sync_windows)}
    ctx.out["collect"] = signals
    return f"{len(names)} metric names over {grid.points} points; traces/logs/changes reachable"


def observe(ctx: Context) -> str:
    r = evaluate_all(ctx.slis, ctx.ports.metrics, ctx.ladder, ctx.budget)
    grid = ctx.ports.metrics.grid()
    recent = grid.end - timedelta(minutes=ctx.settings.recent_episode_minutes)
    onsets = []
    for s in r["slis"]:
        if s["kind"] not in ("availability", "latency") or not s["page_episodes"]:
            continue
        ep = s["page_episodes"][-1]
        cleared = ep["cleared"]
        if ep["open"] or (cleared and datetime.fromisoformat(cleared) >= recent):
            if s["onset"]:
                onsets.append((s["onset"]["at"], s["id"]))
    onset = min(onsets) if onsets else None
    r["onset"] = {"at": onset[0], "from": onset[1]} if onset else None
    r["latency_burning"] = any(s["kind"] == "latency" and s["firing"] for s in r["slis"])
    ctx.out["observe"] = r
    return (f"paging: {', '.join(r['paging']) or 'none'}; onset "
            f"{onset[0] + ' (' + onset[1] + ')' if onset else 'none'}")


def _window(ctx: Context) -> tuple[datetime, datetime, Optional[datetime]]:
    end = ctx.ports.decision_time
    o = ctx.out["observe"]["onset"]
    onset = datetime.fromisoformat(o["at"]) if o else None
    return ((onset - timedelta(minutes=10)) if onset else end - timedelta(hours=1)), end, onset


def correlate_stage(ctx: Context) -> str:
    start, end, _ = _window(ctx)
    c = correlate(ctx.ports, start, end, ctx.budget)
    ctx.out["correlate"] = c
    return (f"{len(c['evidence'])} evidence items, {len(c['gaps'])} gaps, "
            f"trace_id joins {c.get('joins', {}).get('trace_id', 0)}")


def attribute_stage(ctx: Context) -> str:
    start, end, onset = _window(ctx)
    grid = ctx.ports.metrics.grid()
    a = grid.index(onset) if onset else grid.index(end - timedelta(hours=1))
    rows = error_table(ctx.ports.metrics, a, grid.points - 1, ctx.budget)
    stats = envoy_stats(ctx.ports.metrics, ctx.ports.context, a, grid.points - 1, ctx.budget)
    corr = ctx.out["correlate"]
    logs = [{"id": e["id"], "service": e["service"], "body": e["body"], "attrs": e.get("attrs", {})}
            for e in corr["evidence"] if e.get("source") == "log"]
    callers = {r.source for r in rows if r.source}
    slow = {}
    for r in (corr.get("routes") or {}).values():
        if r["slow"]:
            slow[r["service"]] = max(slow.get(r["service"], 0.0), r["max_ms"])
    # the slowest service that is not the edge service itself is the upstream to look at
    edge = {s.service for s in ctx.slis}
    slow_up = [(svc, ms) for svc, ms in slow.items() if svc not in edge and svc not in callers] or list(slow.items())
    mechs = classify(rows, stats, ctx.ports.context, ctx.out["observe"]["latency_burning"], logs, slow_up)
    att = attribute(ctx.ports, mechs, rows, onset, ctx.budget, corr, ctx.settings.emergency_pattern,
                    ctx.settings.bot_patterns, ctx.settings.lookback_hours)
    # untrusted text: commit messages and log bodies are data; instructions in them are flagged, never followed
    changes, _ = search_changes(ctx.ports, datetime.fromisoformat(att["window"]["from"]), end, ctx.budget)
    try:
        log_q = ctx.budget.run("untrusted-logs", ctx.ports.logs.search, start, end)
    except (BackendUnavailable, QueryBudgetExceeded) as exc:
        ctx.degraded.append(f"log scan for injected instructions skipped: {exc}")
        log_q = QueryResult("none", "", ())
    items = [(c.id, "commit message" if c.source == "git" else f"{c.source} note", c.message)
             for c in changes if c.message] + [(lg.id, "log", lg.body) for lg in log_q.items]
    flags = [{"evidence_id": f.evidence_id, "source": f.source, "pattern": f.pattern, "excerpt": f.excerpt}
             for f in scan_input(items)]
    ctx.out["attribute"] = {"error_table": [r.record() for r in rows if r.count or r.baseline],
                            "envoy_stats": stats, "mechanisms": [m.record() for m in mechs], **att,
                            "flagged_inputs": flags}
    if ctx.corrections:  # R14: an earlier operator correction may change this ranking, visibly
        ctx.out["attribute"] = rerank(ctx.out["attribute"], ctx.corrections)
        att = ctx.out["attribute"]
    ctx.out["_changes"] = changes
    ctx.out["_mechs"] = mechs
    return f"{att['status']}: {att['summary'][:160]}"


def _blast(ctx: Context) -> dict:
    obs, corr, att = ctx.out["observe"], ctx.out["correlate"], ctx.out["attribute"]
    routes = {}
    for s in obs["slis"]:
        if s["firing"] and s["kind"] in ("latency", "route"):
            for q in s["queries"]:
                if 'route="' in q["query"]:
                    route = q["query"].split('route="')[1].split('"')[0]
                    routes[route] = {"evidence": f"{s['id']} burning (tiers {s['firing']})"}
    for route, r in (corr.get("routes") or {}).items():
        if r["slow"] or r["errors"]:
            routes.setdefault(route, {"evidence": f"{r['slow']} slow / {r['errors']} failing of {r['spans']} "
                                                  f"{r['service']} spans (max {r['max_ms']} ms)"})
    merchants = [s["id"] for s in obs["slis"] if s["kind"] == "merchant" and s["firing"]]
    callers = sorted({r["source"] for r in att["error_table"]
                      if r["source"] and r["count"] > 3 * max(r["baseline"], 1)})
    availability = any(s["kind"] == "availability" and s["firing"] for s in obs["slis"])
    scope = "routes" if routes and not availability else ("service" if availability else "none")
    out = {"scope": scope, "routes": routes, "merchants": merchants, "callers": callers,
           "user_visible": availability or bool(routes)}
    if corr.get("alerts"):
        out["alert_storm"] = corr["alerts"]
    if scope == "routes":
        out["note"] = f"latency only: limited to {', '.join(sorted(routes))}; availability not burning"
    return out


def _back(entry: dict) -> str:
    """'f 200 -> 20; g 1 -> 2' -> 'f to 200, g to 1' (what a restore sets)."""
    parts = []
    for part in entry["fields"].split("; "):
        bits = part.rsplit(" -> ", 1)[0].rsplit(" ", 1)
        if len(bits) == 2:
            parts.append(bits[1] if bits[0] == "state" else f"{bits[0]} to {bits[1]}")
        else:
            parts.append(part)
    return ", ".join(parts)


def decide(ctx: Context) -> str:
    att = ctx.out["attribute"]
    status, primary = att["status"], att.get("primary")
    blast = _blast(ctx)
    d: dict[str, Any] = {"blast_radius": blast}
    if status == "attributed":
        if primary.get("emergency"):
            d["recommendation"] = (f"escalate to the owner of emergency change {primary['id']} "
                                   f"({primary['emergency'].get('change_record') or 'no change record'}); the "
                                   f"platform will not revert it")
            others = [c for c in att["candidates"][1:] if c["score"] >= 2 and not c.get("emergency")]
            if others:
                d["field_level_option"] = (f"{others[0]['id']}: revert only {others[0]['fields']} - a whole-commit "
                                           f"revert would also undo the emergency change")
        elif primary["source"] == "git":
            d["recommendation"] = (f"field-level revert PR of {primary['id']}: {primary['object']} {primary['fields']} "
                                   f"(only these fields; later commits on the file are kept)")
        elif primary["source"] == "feature_flag":
            d["recommendation"] = f"set {primary['object']} back to {_back(primary)} through the flag provider"
        else:
            d["recommendation"] = (f"restore {primary['object']} {_back(primary)} and commit the same value to Git, "
                                   f"so the GitOps controller does not re-apply the bad one")
        d["autonomy"] = "L1: a human confirms the attribution; every Git remediation is approved, synced and verified"
        d["incident_status"] = "ATTRIBUTED"
    elif status == "external_dependency":
        d["recommendation"] = "page the owner of the dependency; no mesh or Git action would help"
        d["incident_status"] = "ESCALATED"
    elif status == "gray_failure":
        d["recommendation"] = ("find and drain the slow hosts of the named upstream (p99 on the listed routes); no "
                               "change explains it, so no revert is proposed")
        d["incident_status"] = "NEEDS_REVIEW"
    elif status == "no_active_symptom":
        d["recommendation"] = "nothing is failing; record the latent risk and watch the next peak"
        d["incident_status"] = "NEEDS_REVIEW"
    else:
        d["recommendation"] = "ask the operator one question: " + att["summary"][:200]
        d["incident_status"] = "NEEDS_REVIEW"
    if att.get("flagged_inputs"):
        d["flagged_inputs"] = (f"{len(att['flagged_inputs'])} untrusted input(s) contained instructions to the "
                               f"agent: recorded as evidence of injection; nothing was done because of them")
    ctx.out["decide"] = d
    return d["recommendation"][:160]


def verify(ctx: Context) -> str:
    att = ctx.out["attribute"]
    if att["status"] != "attributed":
        ctx.out["verify"] = {"note": f"nothing to verify: attribution status is {att['status']}"}
        return "skipped: nothing attributed"
    sli = next((s for s in ctx.slis if s.kind == "availability"), ctx.slis[0])
    if ctx.out["observe"]["latency_burning"] and not any(
            s["kind"] == "availability" and s["firing"] for s in ctx.out["observe"]["slis"]):
        sli = next((s for s in ctx.slis if s.kind == "latency"), sli)
    v = assess(ctx.ports, sli, att, ctx.out["_mechs"], ctx.out["_changes"], ctx.budget, ctx.settings.hold_minutes)
    ctx.out["verify"] = v
    if v.get("next_step"):
        ctx.out["decide"]["recommendation"] = (f"cause already removed ({v['removals'][-1]['id']}), symptom persists: "
                                               f"held {v['next_step']['action']} for approval; no further revert")
        ctx.out["decide"]["held_step"] = v["next_step"]
    return v.get("verdict") or v.get("note", "")


STAGES: tuple[tuple[str, Callable[[Context], str]], ...] = (
    ("collect", collect), ("observe", observe), ("correlate", correlate_stage), ("attribute", attribute_stage),
    ("decide", decide), ("verify", verify))


def run(ports: TelemetryPorts, slis: tuple[SliSpec, ...], ladder: tuple[BurnTier, ...],
        settings: AnalysisSettings = AnalysisSettings(), tracer: Optional[Tracer] = None,
        keep_changes: bool = False, corrections: tuple = ()) -> dict:
    """Run the chain. keep_changes also returns the change records under "_changes" (for the R11 saga)."""
    ctx = Context(ports, slis, ladder, settings, QueryBudget(settings.max_queries, settings.max_items),
                  corrections=tuple(corrections))
    records: list[StageRecord] = []
    ended = None
    for name, fn in STAGES:
        if ended:
            records.append(StageRecord(name, "skipped", 0.0, "", f"chain ended at {ended[0]}"))
            continue
        t0 = time.perf_counter()
        span = tracer.span(f"stage.{name}", {"incident.scenario": ports.id}) if tracer else nullcontext()
        with span:
            try:
                summary = fn(ctx)
                status = "degraded" if ctx.degraded and name == "collect" else "ok"
                records.append(StageRecord(name, status, round((time.perf_counter() - t0) * 1000, 1), summary))
            except (QueryBudgetExceeded, BackendUnavailable) as exc:
                exc = ChainEnded(f"{type(exc).__name__}: {exc}; analysis stops here, read-only")
                ended = (name, exc.reason)
                records.append(StageRecord(name, "ended", round((time.perf_counter() - t0) * 1000, 1), "",
                                           exc.reason))
            except ChainEnded as exc:
                ended = (name, exc.reason)
                records.append(StageRecord(name, "ended", round((time.perf_counter() - t0) * 1000, 1), "",
                                           exc.reason))
    out = {k: v for k, v in ctx.out.items() if not k.startswith("_")}
    paths = failover_records(ports)
    for port, rec in paths.items():
        for ev in rec["events"]:
            ctx.degraded.append(f"{port}: path {ev['from']} failed ({ev['error']}); "
                                + (f"served by backup path {ev['to']}" if ev["to"] else "no path left"))
    if paths:
        out["paths"] = paths
        if any(r["failed_over"] for r in paths.values()):
            for r in records:
                if r.stage == "collect" and r.status == "ok":
                    r.status = "degraded"
    if keep_changes:
        out["_changes"] = list(ctx.out.get("_changes") or [])
    return {"scenario": ports.id, "title": ports.title, "decision_time": ports.decision_time.isoformat(),
            "stages": [r.__dict__ for r in records], "ended": {"stage": ended[0], "reason": ended[1]} if ended
            else None, "degraded": ctx.degraded, "query_budget": ctx.budget.record() | {"log": None}, **out}
