"""R2: attribute a failure to a specific object, field and change, with evidence.

Algorithm (deterministic; the Reasoning port only reads unstructured logs):

1. Collect failure signals from spans, logs and mesh metrics, each tagged with
   an Envoy response flag (UO, UH, UT, URX, UC, RL, or "-" for a genuine
   upstream error).
2. The dominant flag decides the mechanism (decision table below). The target
   is the upstream named by those signals, matched by exact name only.
3. Every change event is tested against the mechanism: does its field govern
   this failure mode, does it target this upstream, does its value move in the
   harmful direction, did it take effect before the failure began? Candidates
   are ranked by mechanism, not by recency; recency only breaks ties.
4. Evidence gate: an attribution needs at least one metric series, one log
   line and one trace span. Otherwise the platform declines and names what is
   missing (statement R2, Section 7 confidence rule).
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from chabagan.core.evidence import ChangeEvent, EvidenceSet, ScenarioContext, service_from_cluster
from chabagan.core.indicator import IndicatorResult
from chabagan.core.model import MetricSample
from chabagan.core.ports import LogInterpreter, LogReading

ATTRIBUTED = "attributed"
DECLINED = "declined"

KIND_CONFIG = "configuration"
KIND_WORKLOAD = "workload"
KIND_UPSTREAM = "upstream-dependency"
KIND_UNKNOWN = "unknown"


@dataclass(frozen=True)
class Mechanism:
    flag: str
    name: str
    field_patterns: tuple[str, ...]
    lowers_limit: bool  # True: the harmful change is a lower value
    is_cause_in_config: bool  # False: the mesh only reports or amplifies it
    explanation: str


MECHANISMS: dict[str, Mechanism] = {
    "UO": Mechanism("UO", "upstream connection-pool / pending-request overflow", ("connectionpool",), True, True,
                    "the caller's sidecar refused requests because a configured pool limit was reached; "
                    "the upstream itself is not down"),
    "UH": Mechanism("UH", "no healthy upstream (outlier ejection or all hosts down)", ("outlierdetection",), False,
                    True,
                    "the caller had no healthy host left to send to"),
    "UT": Mechanism("UT", "deadline exceeded (504)", ("timeout",), True, True,
                    "the request ran past its configured deadline"),
    "RL": Mechanism("RL", "mesh local rate-limit shedding (429)", ("token_bucket", "ratelimit", "rate_limit"), True,
                    True,
                    "the edge limiter shed requests before the application saw them"),
    "URX": Mechanism("URX", "retry exhaustion", ("retries",), False, False,
                     "retries were exhausted; the retry policy amplifies an upstream failure, it does not cause it"),
    "UC": Mechanism("UC", "upstream connection terminated", (), False, False,
                    "a connection was cut by the upstream process"),
    "-": Mechanism("-", "genuine upstream error", (), False, False,
                   "the upstream answered with an error itself; no mesh limit was involved"),
}
# Tie-break order when two flags have the same amount of evidence.
FLAG_PRIORITY = ("UO", "UH", "UT", "RL", "URX", "UC", "-")

# Metric -> (flag it signals, field keyword it points at, counts the failures?)
METRIC_SIGNALS: dict[str, tuple[str, Optional[str], bool]] = {
    "upstream_rq_pending_overflow": ("UO", "pending", True),
    "upstream_cx_overflow": ("UO", "maxconnections", False),
    "upstream_rq_active_overflow": ("UO", "http2maxrequests", True),
    "upstream_cx_pool_overflow": ("UO", None, False),
    "upstream_outlier_detection_ejections_active": ("UH", "outlierdetection", True),
    "outlier_detection_ejections_active": ("UH", "outlierdetection", True),
    "envoy_http_local_rate_limited": ("RL", "token_bucket", True),
    "upstream_rq_retry": ("URX", "retries", False),
}

_FAILURE_LEVELS = {"warn", "warning", "error", "fatal", "critical"}


@dataclass(frozen=True)
class Signal:
    flag: str
    kind: str  # metric | log | span
    evidence_id: str
    target: Optional[str]
    detail: str
    pod: Optional[str] = None
    subset: Optional[str] = None
    value: Optional[float] = None
    metric_name: Optional[str] = None


@dataclass
class Candidate:
    change: ChangeEvent
    supported: bool
    reasons: list[str]
    caveats: list[str]
    linked_by_log: Optional[str] = None


@dataclass
class Attribution:
    status: str
    kind: str
    mechanism: Optional[Mechanism]
    target_service: Optional[str]
    change: Optional[ChangeEvent] = None
    related_changes: list[ChangeEvent] = field(default_factory=list)
    distinguishing_metric: Optional[str] = None
    leading_indicator: Optional[str] = None
    workload: Optional[str] = None
    evidence: dict[str, list[str]] = field(default_factory=lambda: {"metrics": [], "logs": [], "spans": []})
    ruled_out: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    log_readings: list[LogReading] = field(default_factory=list)
    amplifier: Optional[ChangeEvent] = None

    @property
    def summary(self) -> str:
        if self.status == ATTRIBUTED and self.change is not None:
            c = self.change
            return (f"{c.object_ref} {c.field}: {c.previous_value} -> {c.current_value} "
                    f"(change {c.change_ref}) - {self.mechanism.name if self.mechanism else ''}")
        if self.kind == KIND_WORKLOAD and self.workload:
            return f"no configuration cause; single workload fault on {self.workload}"
        prefix = ""
        if self.change is not None:
            c = self.change
            prefix = (f"correlated with {c.object_ref} {c.field} {c.previous_value} -> {c.current_value} "
                      f"(change {c.change_ref}); ")
        why = self.missing_evidence or self.unresolved or ["insufficient evidence"]
        return prefix + "not attributed: " + "; ".join(why)


# --------------------------------------------------------------------------- signals


def _metric_target(m: MetricSample) -> Optional[str]:
    return (
        service_from_cluster(m.labels.get("cluster"))
        or m.labels.get("destination_service")
        or m.labels.get("workload")
    )


def collect_signals(metrics: list[MetricSample], evidence: EvidenceSet,
                    readings: dict[str, LogReading]) -> list[Signal]:
    signals: list[Signal] = []
    for s in evidence.spans:
        if not s.is_error:
            continue
        status = s.http_status
        flag = s.response_flags
        if flag is None and status == 429:
            flag = "RL"
        if flag is None and s.span_kind == "SERVER" and status is not None and status >= 500:
            flag = "-" if s.pod is None else "UC"
        if flag is None:
            continue
        target = s.service if flag == "RL" or s.span_kind == "SERVER" else s.upstream
        signals.append(Signal(flag, "span", s.id, target,
                              f"{s.span_kind} span of {s.service} -> {s.upstream or '-'} status {status} flag {flag}",
                              pod=s.pod, subset=s.subset))
    for line in evidence.logs:
        reading = readings.get(line.id)
        if reading is None or reading.flag is None:
            continue
        if line.level.lower() not in _FAILURE_LEVELS:
            continue
        target = line.service if reading.flag == "RL" else (line.upstream or _upstream_in_message(line.message))
        signals.append(Signal(reading.flag, "log", line.id, target,
                              f"{line.service} log read by {reading.reader}: {reading.rationale}",
                              subset=_subset_in_message(line.message)))
    for m in metrics:
        spec = METRIC_SIGNALS.get(m.name)
        if spec is None and m.name == "istio_requests_total":
            flag = m.labels.get("response_flags")
            if flag and flag != "-" and m.value > 0:
                signals.append(Signal(flag, "metric", m.id, m.labels.get("destination_service"),
                                      f"istio_requests_total response_flags={flag} = {m.value:g}",
                                      value=m.value, metric_name=m.name))
            continue
        if spec is None or m.value <= 0:
            continue
        flag, _, _ = spec
        target = m.labels.get("workload") if flag == "RL" else _metric_target(m)
        signals.append(Signal(flag, "metric", m.id, target, f"{m.source_name or m.name} = {m.value:g}",
                              value=m.value, metric_name=m.name))
    return signals


def _upstream_in_message(message: str) -> Optional[str]:
    match = re.search(r'"upstream"\s*:\s*"([a-z0-9-]+)"', message)
    return match.group(1) if match else None


def _subset_in_message(message: str) -> Optional[str]:
    match = re.search(r'"subset"\s*:\s*"([a-z0-9-]+)"', message)
    return match.group(1) if match else None


def _dominant(signals: list[Signal]) -> Optional[str]:
    if not signals:
        return None
    counts = Counter(s.flag for s in signals)
    best = max(counts.values())
    tied = [f for f in counts if counts[f] == best]
    return min(tied, key=lambda f: FLAG_PRIORITY.index(f) if f in FLAG_PRIORITY else len(FLAG_PRIORITY))


# --------------------------------------------------------------------------- candidates


def _num(value: Optional[str]) -> Optional[float]:
    try:
        return float(value) if value is not None else None
    except ValueError:
        return None


def _leaf(field_path: str) -> str:
    return re.sub(r"\[.*?\]", "", field_path.split(".")[-1])


def _log_link(change: ChangeEvent, evidence: EvidenceSet, target: Optional[str]) -> Optional[str]:
    """A failure log from the target that names this field and its new value, e.g. maxConnections=0."""
    if change.current_value is None:
        return None
    pattern = re.compile(rf"\b{re.escape(_leaf(change.field))}\s*[=:]\s*{re.escape(change.current_value)}\b", re.I)
    for line in evidence.logs:
        if line.level.lower() in _FAILURE_LEVELS and (target is None or line.service == target):
            if pattern.search(line.message):
                return line.id
    return None


def evaluate_candidate(change: ChangeEvent, mech: Mechanism, target: Optional[str], subset: Optional[str],
                       onset: Optional[datetime], evidence: EvidenceSet) -> Candidate:
    reasons: list[str] = []
    caveats: list[str] = []
    fld = change.field.lower()
    linked = _log_link(change, evidence, target)

    if subset:
        mech_ok = subset in fld or change.object_name.endswith(f"-{subset}")
        target_ok = target is not None and change.object_name in (target, f"{target}-{subset}")
    else:
        mech_ok = any(p in fld for p in mech.field_patterns)
        # The limiter is configured on the gateway, not on a service named after it.
        target_ok = mech.flag == "RL" or change.object_name == target

    if linked:
        reasons.append(f"log {linked} names {_leaf(change.field)}={change.current_value} at the failing service")
    if not mech_ok and not linked:
        why = (f"field {change.field} does not govern the canary subset '{subset}'" if subset
               else f"field {change.field} does not govern {mech.name}")
        return Candidate(change, False, [why], caveats)
    if not target_ok and not linked:
        return Candidate(change, False, [f"targets {change.object_ref}; the failing upstream is {target}"], caveats)

    if mech.lowers_limit and not linked:
        old, new = _num(change.previous_value), _num(change.current_value)
        if old is not None and new is not None and new >= old:
            return Candidate(change, False, [
                f"{change.field} went {change.previous_value} -> {change.current_value}; "
                f"a higher limit cannot cause {mech.name}"], caveats)
        if old is not None and new is not None:
            reasons.append(f"{_leaf(change.field)} lowered {change.previous_value} -> {change.current_value}")

    if onset is not None and change.effective_at > onset:
        caveats.append(
            f"change took effect at {change.effective_at.isoformat()} but failures were already present at "
            f"{onset.isoformat()} (timing inconsistent; see statement Section 17 item 10)")
    elif onset is not None:
        reasons.append(f"took effect {change.effective_at.isoformat()}, before the failures began")
    reasons.append(f"field {change.field} governs {mech.name}" if mech_ok else "linked by log evidence")
    return Candidate(change, True, reasons, caveats, linked)


def _rank_key(c: Candidate):
    # Mechanism first (log link, consistent timing), recency only as the last tie-break.
    return (c.linked_by_log is not None, not c.caveats, c.change.effective_at)


# --------------------------------------------------------------------------- main entry


def _onset(indicator: Optional[IndicatorResult]) -> Optional[datetime]:
    if indicator is None:
        return None
    failing = [p.timestamp for p in indicator.points if p.errors > 0]
    return min(failing) if failing else None


def attribute(indicator: Optional[IndicatorResult], metrics: list[MetricSample], evidence: EvidenceSet,
              context: ScenarioContext, interpreter: LogInterpreter) -> Attribution:
    readings = {line.id: interpreter.read(line) for line in evidence.logs}
    signals = collect_signals(metrics, evidence, readings)
    flag = _dominant(signals)
    log_readings = list(readings.values())

    if flag is None:
        return Attribution(DECLINED, KIND_UNKNOWN, None, None, log_readings=log_readings,
                           missing_evidence=["no failure signal in metrics, logs or spans names a failure mode"],
                           reasons=["anomaly present but no mesh, log or trace signal explains it"])

    mech = MECHANISMS.get(flag) or Mechanism(flag, f"response flag {flag}", (), False, False, "unrecognised flag")
    sigs = [s for s in signals if s.flag == flag]
    targets = Counter(s.target for s in sigs if s.target)
    target = targets.most_common(1)[0][0] if targets else None
    subsets = Counter(s.subset for s in sigs if s.subset)
    subset = subsets.most_common(1)[0][0] if subsets else None
    pods = Counter(s.pod for s in sigs if s.pod)
    onset = _onset(indicator)

    if subset and flag == "-":
        mech = Mechanism("-", f"failing '{subset}' subset (genuine upstream errors from the {subset} only)",
                         (), False, False, f"only the {subset} subset of the upstream returns errors")
    result = Attribution(ATTRIBUTED, KIND_CONFIG, mech, target, log_readings=log_readings)
    result.evidence = {
        "metrics": sorted({s.evidence_id for s in sigs if s.kind == "metric"}),
        "logs": sorted({s.evidence_id for s in sigs if s.kind == "log"}),
        "spans": sorted({s.evidence_id for s in sigs if s.kind == "span"}),
    }
    symptom = [m.id for m in metrics if m.name == "http_requests_errors_total" and m.value > 0]
    result.evidence["metrics"] = sorted(set(result.evidence["metrics"]) | set(symptom))
    if not any(s.kind == "metric" for s in sigs):
        result.unresolved.append(
            f"no mesh counter for {mech.name} was collected; the mechanism rests on span and log flags only")
    if subset:
        result.evidence["metrics"] = sorted(set(result.evidence["metrics"]) | {
            m.id for m in metrics if subset in m.labels.values() and "error" in m.name})
    result.reasons.append(f"dominant failure mode {flag}: {mech.name} ({len(sigs)} signals)")
    counts = Counter(s.flag for s in signals if s.flag not in ("URX",) or flag == "URX")
    rivals = [(f, n) for f, n in counts.items() if f != flag and f != "-" and n * 2 >= len(sigs)]
    for rival, n in rivals:
        result.unresolved.append(
            f"evidence disagrees on the failure mode: {flag} ({len(sigs)} signals) vs {rival} ({n} signals)")
    result.reasons.append(mech.explanation)

    # Distinguishing metric and leading indicator (Appendix B, Section 17 item 2).
    mets = [s for s in sigs if s.kind == "metric" and s.metric_name in METRIC_SIGNALS]
    counting = [s for s in mets if METRIC_SIGNALS[s.metric_name][2]]
    if counting:
        result.distinguishing_metric = max(counting, key=lambda s: s.value or 0).metric_name
    elif mets:
        result.distinguishing_metric = max(mets, key=lambda s: s.value or 0).metric_name
    leading = [s for s in mets if s.metric_name != result.distinguishing_metric]
    if leading:
        result.leading_indicator = leading[0].metric_name

    # Is the upstream actually down? Rule it out (or in) with replica and server-span evidence.
    _rule_on_upstream_health(result, metrics, evidence, target)
    for s in evidence.spans:
        if s.span_kind == "CLIENT" and s.is_error and s.upstream == target and s.service != target:
            result.ruled_out.append(
                f"{s.service} is not the broken thing: its failing span {s.id} is a CLIENT call to {target}")
            break

    # Single workload fault (scenario E): one pod, connection terminations, no config cause.
    if pods and len(pods) == 1 and flag in ("UC", "-") and not subset:
        pod = next(iter(pods))
        result.kind = KIND_WORKLOAD
        result.workload = pod
        result.status = DECLINED
        result.reasons.append(f"failures come from one pod, {pod}; the other replicas serve normally")
        result.missing_evidence.append("no configuration change explains a single-pod failure")
        result.evidence["metrics"] = sorted(set(result.evidence["metrics"]) | {
            m.id for m in metrics if m.labels.get("pod") == pod or m.labels.get("deployment") == target})
        result.evidence["logs"] = sorted(set(result.evidence["logs"]) | {
            ln.id for ln in evidence.logs if pod in ln.message})
        if target in context.services:
            result.ruled_out.append(f"{target} as a whole: only one of its replicas is failing")
        return result

    cands = [evaluate_candidate(c, mech, target, subset, onset, evidence) for c in evidence.changes]
    supported = sorted([c for c in cands if c.supported], key=_rank_key, reverse=True)
    for c in cands:
        if not c.supported:
            result.ruled_out.append(f"{c.change.change_ref} ({c.change.object_ref} {c.change.field}): {c.reasons[0]}")

    if not mech.is_cause_in_config and not subset:
        # URX / genuine upstream errors: the mesh reports or amplifies, it does not cause.
        result.status = DECLINED
        result.kind = KIND_UPSTREAM
        amp = next((ch for ch in evidence.changes if "retries" in ch.field.lower()), None)
        if amp is not None and flag == "URX":
            result.amplifier = amp
            result.ruled_out = [r for r in result.ruled_out if not r.startswith(f"{amp.change_ref} ")]
            result.reasons.append(
                f"{amp.object_ref} {amp.field} {amp.previous_value} -> {amp.current_value} "
                f"multiplies attempts; it is an amplifier, not the cause")
        origin = [s for s in evidence.spans if s.span_kind == "SERVER" and s.is_error and s.service == target]
        if origin:
            result.reasons.append(f"{target} itself returns errors (SERVER span {origin[0].id}): "
                                  f"the failure originates in the upstream, outside the mesh configuration")
            result.evidence["spans"] = sorted(set(result.evidence["spans"]) | {origin[0].id})
        result.missing_evidence.append(
            f"no configuration change explains why {target} returns errors; review the {target} application "
            f"and its dependencies")
        return result

    if not supported:
        result.status = DECLINED
        result.kind = KIND_UNKNOWN
        result.missing_evidence.append(
            f"no change event to a field governing {mech.name} on {target or 'the failing upstream'}")
        return result

    best = supported[0]
    if subset:
        result.reasons.append(
            f"failures are confined to the '{subset}' subset of {target}; the stable subset is not the cause")
    group = [c for c in supported if c.change.change_ref == best.change.change_ref]
    primary = _primary_field(group, result.distinguishing_metric)
    result.change = primary.change
    result.related_changes = [c.change for c in group if c is not primary]
    result.reasons.extend(primary.reasons)
    result.unresolved.extend(primary.caveats)
    if best.linked_by_log:
        result.evidence["logs"] = sorted(set(result.evidence["logs"]) | {best.linked_by_log})
    for other in supported[1:]:
        if other.change.change_ref != best.change.change_ref:
            result.ruled_out.append(
                f"{other.change.change_ref} ({other.change.object_ref} {other.change.field}): plausible by "
                f"mechanism but ranked lower ({'timing inconsistent' if other.caveats else 'earlier change'})")

    # Evidence gate: metric + log + span, all of which must exist in the store.
    known = evidence.ids() | {m.id for m in metrics}
    for kind in ("metrics", "logs", "spans"):
        result.evidence[kind] = [i for i in result.evidence[kind] if i in known]
        if not result.evidence[kind]:
            result.missing_evidence.append(f"no supporting {kind[:-1]} for {mech.name}")
    if rivals:
        result.missing_evidence.append("signals name two different failure modes; a reviewer must choose")
    if result.missing_evidence:
        result.status = DECLINED
        result.reasons.append("evidence gate failed: correlated with the change above, not attributed")
    return result


def _primary_field(group: list[Candidate], distinguishing: Optional[str]) -> Candidate:
    """Within one commit, prefer the field the counting metric points at (Section 17 items 2-3)."""
    keyword = METRIC_SIGNALS.get(distinguishing or "", (None, None, None))[1]
    if keyword:
        for c in group:
            if keyword in c.change.field.lower():
                return c
    return group[0]


def _rule_on_upstream_health(result: Attribution, metrics: list[MetricSample], evidence: EvidenceSet,
                             target: Optional[str]) -> None:
    if not target:
        return
    ready = [m for m in metrics if m.name == "kube_deployment_status_replicas_ready"
             and m.labels.get("deployment") == target]
    ok_server = [s for s in evidence.spans if s.service == target and s.span_kind == "SERVER" and not s.is_error]
    if ready and ready[0].value > 0 and (ok_server or result.mechanism and result.mechanism.flag in ("UO", "RL")):
        detail = f"{target} pod failure: {ready[0].value:g} replicas Ready ({ready[0].id})"
        if ok_server:
            detail += f", server span {ok_server[0].id} answers OK"
        result.ruled_out.append(detail)
        result.evidence["metrics"] = sorted(set(result.evidence["metrics"]) | {ready[0].id})
    elif ready and ready[0].value == 0:
        result.reasons.append(f"{target} has 0 Ready replicas ({ready[0].id}): the upstream is down")
        result.evidence["metrics"] = sorted(set(result.evidence["metrics"]) | {ready[0].id})
