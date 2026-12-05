"""R1 -> R3 as one pure function, so the incident service and the CLI share it.

The same telemetry always gives the same analysis; nothing here reads a
clock, a file or a store.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Optional

from chabagan.core.attribution import ATTRIBUTED, Attribution, attribute
from chabagan.core.blast import BlastRadius, assess
from chabagan.core.burn import BudgetResult, LadderResult, error_budget, evaluate_ladder
from chabagan.core.evidence import ChangeEvent, EvidenceSet, ScenarioContext
from chabagan.core.indicator import IndicatorResult, compare_paths, compute_from_metrics, compute_from_requests
from chabagan.core.model import TelemetrySet
from chabagan.core.ports import LogInterpreter
from chabagan.core.slo import SLOConfig


@dataclass(frozen=True)
class ScenarioBundle:
    """Everything observed for one incident window."""

    id: str
    title: str
    telemetry: TelemetrySet
    evidence: EvidenceSet
    context: ScenarioContext
    reading: str = "part1"
    service: str = ""  # whose SLO applies; "" = the service the platform was started for


@dataclass(frozen=True)
class Analysis:
    by_requests: IndicatorResult
    by_metrics: IndicatorResult
    paths_agree: bool
    paths_detail: str
    ladder: LadderResult
    budget: BudgetResult
    attribution: Attribution
    blast: BlastRadius


def analyse(bundle: ScenarioBundle, slo: SLOConfig, interpreter: LogInterpreter) -> Analysis:
    tel = bundle.telemetry
    by_req = compute_from_requests(tel.observations, tel.window, slo)
    by_met = compute_from_metrics(tel.metrics, tel.window, slo)
    agreement = compare_paths(by_req, by_met)
    ladder = evaluate_ladder(by_req, slo)
    budget = error_budget(by_req, slo)
    attr = attribute(by_req, tel.metrics, bundle.evidence, bundle.context, interpreter)
    blast = assess(by_req, tel.observations, ladder, attr, tel.metrics, bundle.evidence, bundle.context, slo)
    return Analysis(by_req, by_met, agreement.agree, agreement.detail, ladder, budget, attr, blast)


def confirmed(attribution: Attribution, reviewer: str, change: Optional[ChangeEvent] = None,
              workload: Optional[str] = None, kind: Optional[str] = None) -> Attribution:
    """The attribution a reviewer confirmed or corrected (a decision, not a computation)."""
    reasons = list(attribution.reasons) + [f"confirmed by {reviewer}"]
    updates: dict[str, Any] = {"status": ATTRIBUTED, "reasons": reasons}
    if change is not None:
        updates["change"] = change
        if attribution.change is None or change.change_ref != attribution.change.change_ref:
            updates["related_changes"] = []
            reasons.append(f"{reviewer} named change {change.change_ref} as the cause")
    if workload is not None:
        updates["workload"] = workload
    if kind is not None:
        updates["kind"] = kind
    return replace(attribution, **updates)


def attribution_record(a: Attribution) -> dict[str, Any]:
    """Serialisable view of an attribution for the history."""
    c = a.change
    return {
        "status": a.status,
        "kind": a.kind,
        "summary": a.summary,
        "mechanism": a.mechanism.name if a.mechanism else None,
        "flag": a.mechanism.flag if a.mechanism else None,
        "target_service": a.target_service,
        "object": c.object_ref if c else None,
        "field": c.field if c else None,
        "previous_value": c.previous_value if c else None,
        "current_value": c.current_value if c else None,
        "change_event": c.change_ref if c else None,
        "author": c.author if c else None,
        "related_changes": [f"{r.field}: {r.previous_value} -> {r.current_value}" for r in a.related_changes],
        "distinguishing_metric": a.distinguishing_metric,
        "leading_indicator": a.leading_indicator,
        "workload": a.workload,
        "amplifier": (f"{a.amplifier.object_ref} {a.amplifier.field} {a.amplifier.previous_value} -> "
                      f"{a.amplifier.current_value}") if a.amplifier else None,
        "evidence": {k: list(v) for k, v in a.evidence.items()},
        "ruled_out": list(a.ruled_out),
        "unresolved": list(a.unresolved),
        "missing_evidence": list(a.missing_evidence),
        "reasons": list(a.reasons),
    }


def indicator_record(an: Analysis) -> dict[str, Any]:
    r, m, lad, b = an.by_requests, an.by_metrics, an.ladder, an.budget
    return {
        "service": r.service,
        "objective": r.objective,
        "window": {"start": r.window.start.isoformat(), "end": r.window.end.isoformat()},
        "requests_path": {"raw": [r.raw_errors, r.raw_total], "user_visible": [r.user_errors, r.user_total],
                          "sli": r.indicator},
        "metrics_path": {"raw": [m.raw_errors, m.raw_total], "user_visible": [m.user_errors, m.user_total],
                         "sli": m.indicator},
        "paths_agree": an.paths_agree,
        "paths_detail": an.paths_detail,
        "exclusions": [{"rule": e.rule_id, "enabled": e.enabled, "removed_requests": e.removed_requests,
                        "removed_failures": e.removed_errors} for e in r.exclusions],
        "burn": {"pages": lad.pages, "highest_tier": lad.highest_tier, "fill_policy": lad.fill_policy,
                 "tiers": [{"tier": t.tier, "long": t.long.burn, "short": t.short.burn, "factor": t.factor,
                            "fires": t.fires, "evaluable": t.evaluable} for t in lad.tiers]},
        "budget": {"allowed_failures": b.allowed_failures, "failures_charged": b.failures_charged,
                   "consumed_fraction": b.consumed_fraction, "assumption": b.assumption},
    }


def blast_record(b: BlastRadius) -> dict[str, Any]:
    amp = b.amplification
    return {
        "severity": b.severity,
        "reason": b.severity_reason,
        "services": list(b.services),
        "routes": dict(b.routes),
        "pods": list(b.pods),
        "user_visible": [b.user_visible_errors, b.user_visible_requests],
        "excluded_failures": dict(b.excluded_failures),
        "amplification": {"failed_attempt_rate": amp.failed_attempt_rate,
                          "internal_error_rate": amp.internal_error_rate,
                          "attempts_per_failed_request": amp.attempts_per_failed_request,
                          "load_amplification": amp.load_amplification, "counters": list(amp.counter_ids)},
    }
