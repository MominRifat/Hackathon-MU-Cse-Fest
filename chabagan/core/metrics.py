"""The platform's metrics for a live dashboard (statement 14B), in the Prometheus text format.

Three groups, each a pure function over state the platform already keeps:

- per service (`service_families`): request rate, user-visible error ratio, burn rate with its windows,
  error budget remaining and the observations each exclusion rule removed. These are the numbers the
  platform decided on (the `indicator_computed` record of the service's latest incident), not a second
  computation that could disagree with it. After a verified recovery the ratio and burn are the verified
  ones, so the page alert clears on evidence and not on a status change.
- the platform's own traffic (`request_families`): cumulative counters and a latency histogram per
  instance, so rate, error ratio, burn and percentiles are computed by the dashboard over any window.
- work (`work_families`): worker heartbeat, queue depth and age, action outcomes, alert state.

Counters that are folded from the shared event store are the same on every instance: aggregate them with
max(), not sum(). Per-instance counters (requests, latency) are summed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable, Mapping, Optional, Sequence

LATENCY_BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
ACTION_OUTCOMES = {"action_executed": "executed", "action_replayed": "replayed", "action_refused": "refused"}


@dataclass
class Family:
    name: str
    kind: str  # counter | gauge | histogram
    help: str
    samples: list[tuple[str, dict, float]] = field(default_factory=list)  # (suffix, labels, value)

    def add(self, value: float, suffix: str = "", **labels: Any) -> "Family":
        self.samples.append((suffix, {k: str(v) for k, v in labels.items()}, float(value)))
        return self


def _escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _num(v: float) -> str:
    return str(int(v)) if float(v).is_integer() and abs(v) < 1e15 else repr(float(v))


def render(families: Iterable[Family]) -> str:
    out: list[str] = []
    for f in families:
        if not f.samples:
            continue
        out.append(f"# HELP {f.name} {f.help}")
        out.append(f"# TYPE {f.name} {f.kind}")
        for suffix, labels, value in f.samples:
            lab = ",".join(f'{k}="{_escape(v)}"' for k, v in labels.items())
            out.append(f"{f.name}{suffix}{{{lab}}} {_num(value)}" if lab else f"{f.name}{suffix} {_num(value)}")
    return "\n".join(out) + "\n"


def _seconds(window: Mapping[str, str]) -> float:
    return max(1.0, (datetime.fromisoformat(window["end"]) - datetime.fromisoformat(window["start"])).total_seconds())


def _range(seconds: float) -> str:
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= n and seconds % n == 0:
            return f"{int(seconds // n)}{unit}"
    return f"{int(seconds)}s"


def service_families(incidents: Sequence[Mapping[str, Any]], ladder: Sequence[Any],
                     objectives: Optional[Mapping[str, float]] = None) -> list[Family]:
    """`incidents` are incident views, oldest first; the latest one per service is what is shown.
    `objectives` are the configured SLOs, exported for every service whether or not it has an incident."""
    latest: dict[str, Mapping[str, Any]] = {}
    for inc in incidents:
        svc = (inc.get("indicator") or {}).get("service")
        if svc:
            latest[svc] = inc
    tiers = {t.tier: (t.long_seconds, t.short_seconds, t.factor) for t in ladder}
    rate = Family("chabagan_sli_request_rate", "gauge",
                  "User-visible requests per second of the service over the evaluated window")
    err = Family("chabagan_sli_user_visible_error_ratio", "gauge",
                 "Failed share of user-visible requests after exclusions (verified value after a recovery)")
    burn = Family("chabagan_sli_burn_rate", "gauge",
                  "Error budget burn rate per ladder tier and window (1 = exactly on budget)")
    thr = Family("chabagan_sli_burn_threshold", "gauge", "Burn rate at which the tier pages (both windows)")
    budget = Family("chabagan_sli_error_budget_remaining_ratio", "gauge",
                    "Share of the SLO window's error budget not yet consumed")
    excl = Family("chabagan_sli_excluded_observations", "gauge",
                  "Observations removed from the indicator by each exclusion rule in the evaluated window")
    obj = Family("chabagan_sli_objective", "gauge", "The service's SLO objective")
    info = Family("chabagan_sli_source_info", "gauge", "Which incident and scenario the service's numbers come from")
    for svc, inc in sorted(latest.items()):
        ind = inc["indicator"]
        bad, total = (ind.get("requests_path") or ind.get("metrics_path") or {}).get("user_visible", [0, 0])
        objective = float(ind.get("objective") or 0)
        allowed = 1 - objective
        ver = inc.get("verification") or {}
        # the stored verification carries the measured values; "recovered" is their comparison
        verified = ver.get("sli_after") is not None and float(ver["sli_after"]) >= objective
        ratio = (1 - float(ver["sli_after"])) if verified else (bad / total if total else 0.0)
        state = "verified-after-remediation" if verified else "as-detected"
        rate.add(total / _seconds(ind["window"]) if ind.get("window") else 0.0, service=svc)
        err.add(ratio, service=svc)
        for t in (ind.get("burn") or {}).get("tiers", []):
            long_s, short_s, factor = tiers.get(t["tier"], (0, 0, t.get("factor", 0)))
            for which, secs in (("long", long_s), ("short", short_s)):
                value = (ratio / allowed if allowed else 0.0) if verified else float(t.get(which) or 0.0)
                burn.add(value, service=svc, tier=t["tier"], window=which, range=_range(secs) if secs else which)
            thr.add(factor, service=svc, tier=t["tier"])
        consumed = ver.get("budget_consumed")  # includes what burned until the fix was verified
        if not isinstance(consumed, (int, float)):
            consumed = (ind.get("budget") or {}).get("consumed_fraction")
        if consumed is not None:
            budget.add(max(0.0, 1 - float(consumed)), service=svc)
        for e in ind.get("exclusions", []):
            excl.add(e.get("removed_requests", 0), service=svc, rule=e["rule"],
                     enabled=str(bool(e.get("enabled", True))).lower())
        info.add(1, service=svc, incident=inc["id"], scenario=inc.get("scenario", ""), status=inc.get("status", ""),
                 state=state)
    known = dict(objectives or {})
    for svc, inc in latest.items():
        known.setdefault(svc, float(inc["indicator"].get("objective") or 0))
    for svc, objective in sorted(known.items()):
        obj.add(objective, service=svc)
    return [rate, err, burn, thr, budget, excl, obj, info]


def request_families(stats: Mapping[str, Any], instance: str, service: str) -> list[Family]:
    """`stats` is RequestStats.cumulative(): counters since this instance started."""
    http = Family("chabagan_http_requests_total", "counter", "Requests served by this instance, by route and class")
    for (route, cls), n in sorted(stats["http"].items()):
        http.add(n, instance=instance, route=route, **{"class": cls})
    lat = Family("chabagan_http_request_duration_seconds", "histogram",
                 "Server-side duration of user requests (probes and meta routes excluded)")
    acc = 0
    for le, n in zip(LATENCY_BUCKETS, stats["buckets"], strict=True):
        acc += n
        lat.add(acc, "_bucket", instance=instance, le=f"{le:g}")
    lat.add(stats["count"], "_bucket", instance=instance, le="+Inf")
    lat.add(stats["sum"], "_sum", instance=instance)
    lat.add(stats["count"], "_count", instance=instance)
    ev = Family("chabagan_sli_events_total", "counter",
                "The platform's own user requests counted by its availability indicator (5xx is bad)")
    for outcome in ("good", "bad"):
        ev.add(stats["sli"].get(outcome, 0), service=service, instance=instance, outcome=outcome)
    ex = Family("chabagan_sli_excluded_total", "counter",
                "The platform's own requests left out of its indicator, by rule")
    for rule, n in sorted(stats["excluded"].items()):
        ex.add(n, service=service, instance=instance, rule=rule)
    return [http, lat, ev, ex]


def work_families(instance: str, outbox: Mapping[str, Any], heartbeats: Mapping[str, tuple[datetime, dict]],
                  now: datetime, stall_seconds: float, histories: Mapping[str, Sequence[Mapping[str, Any]]],
                  statuses: Mapping[str, str], alerts: Sequence[Mapping[str, Any]]) -> list[Family]:
    up = Family("chabagan_up", "gauge", "1 while this instance answers").add(1, instance=instance)
    depth = Family("chabagan_outbox_depth", "gauge", "Messages waiting in the outbox").add(
        outbox["depth"], instance=instance)
    age = Family("chabagan_outbox_oldest_ready_age_seconds", "gauge",
                 "Age of the oldest message that is ready to be processed").add(
        outbox["oldest_ready_age_seconds"], instance=instance)
    dead = Family("chabagan_outbox_dead_total", "counter", "Messages given up on after every retry").add(
        outbox["dead"], instance=instance)
    msgs = Family("chabagan_outbox_messages", "gauge", "Outbox messages by status and kind")
    for status, kinds in sorted((outbox.get("by_status") or {}).items()):
        for kind, n in sorted(kinds.items()):
            msgs.add(n, status=status, kind=kind)
    hb = Family("chabagan_heartbeat_timestamp_seconds", "gauge", "Unix time of the last heartbeat")
    hb_age = Family("chabagan_worker_heartbeat_age_seconds", "gauge", "Seconds since the worker's last heartbeat")
    alive = Family("chabagan_worker_alive", "gauge", "1 while the heartbeat is fresher than the stall threshold")
    done = Family("chabagan_worker_processed_total", "counter", "Messages the worker has processed")
    for name, (ts, info) in sorted(heartbeats.items()):
        secs = (now - ts).total_seconds()
        hb.add(round(ts.timestamp()), name=name)
        hb_age.add(round(max(0.0, secs), 1), name=name)
        alive.add(int(secs <= stall_seconds), name=name)
        done.add(info.get("processed", 0), name=name)
    actions = Family("chabagan_actions_total", "counter",
                     "Remediation actions by outcome, folded from the audit trail (same on every instance: use max)")
    counts: dict[tuple[str, str], int] = {}
    for events in histories.values():
        names = {}  # idempotency key -> action name, for records that carry only the key
        for e in events:
            d = e.get("data") or {}
            if d.get("action") and d.get("idempotency_key"):
                names[d["idempotency_key"]] = d["action"]
        for e in events:
            d = e.get("data") or {}
            outcome = ACTION_OUTCOMES.get(e["type"])
            if e["type"] == "processing_failed" and d.get("idempotency_key") and "error" in d:
                outcome = "failed"
            if outcome:
                name = d.get("action") or names.get(d.get("idempotency_key"), "") or \
                    str(d.get("idempotency_key", "unknown")).split(":")[0]
                counts[(name, outcome)] = counts.get((name, outcome), 0) + 1
    for (name, outcome), n in sorted(counts.items()):
        actions.add(n, action=name, outcome=outcome)
    for outcome in ("executed", "failed"):  # always present, so a dashboard shows 0 and not "no data"
        if not any(o == outcome for _, o in counts):
            actions.add(0, action="none", outcome=outcome)
    inc = Family("chabagan_incidents", "gauge", "Incidents by status")
    by: dict[str, int] = {}
    for s in statuses.values():
        by[s] = by.get(s, 0) + 1
    for s, n in sorted(by.items()):
        inc.add(n, status=s)
    firing = Family("chabagan_alert_firing", "gauge", "Platform alerts currently firing, by rule")
    fired = Family("chabagan_alert_transitions_total", "counter", "Recorded alert transitions, by rule and event")
    rules = ("indicator-page-burn", "worker-stalled-or-queue-age", "self-heal-reverted-platform-action")
    for rule in rules:
        rows = [a for a in alerts if a["alert"] == rule]
        firing.add(sum(1 for a in rows if a["firing"]), alert=rule)
        for event in ("alert_firing", "alert_cleared"):
            fired.add(sum(1 for a in rows for h in a["history"] if h["event"] == event), alert=rule, event=event)
    reverts = Family("chabagan_selfheal_reverts_total", "counter",
                     "Times a self-healing controller undid a platform action").add(
        sum(1 for a in alerts if a["alert"] == rules[2] for h in a["history"] if h["event"] == "alert_firing"))
    return [up, depth, age, dead, msgs, hb, hb_age, alive, done, actions, inc, firing, fired, reverts]


def own_exclusion(route: str, skip: tuple[str, ...]) -> Optional[str]:
    """Which rule keeps one of the platform's own requests out of its indicator, if any."""
    route = route.split(" ")[-1]  # "GET /health" -> "/health"
    if route.startswith(("/health", "/ready", "/lb-health")):
        return "health-probe"
    if route.startswith("/metrics"):
        return "metrics-scrape"
    if route == "/" or route.startswith(skip):
        return "operator-console-and-meta"
    return None
