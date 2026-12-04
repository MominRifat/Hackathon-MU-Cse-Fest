"""R3: blast radius, internal amplification versus user-visible impact, severity.

Severity comes from measured impact and the burn rate, never from how many
error lines were logged (statement Section 3, Section 8).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Optional

from chabagan.core.attribution import DECLINED, KIND_UNKNOWN, KIND_WORKLOAD, Attribution
from chabagan.core.burn import LadderResult
from chabagan.core.evidence import EvidenceSet, ScenarioContext
from chabagan.core.exclusions import matches
from chabagan.core.indicator import IndicatorResult
from chabagan.core.model import MetricSample, RequestObservation
from chabagan.core.slo import SLOConfig

SEV1, SEV2, SEV3, UNATTRIBUTED = "SEV-1", "SEV-2", "SEV-3", "UNATTRIBUTED"


@dataclass(frozen=True)
class Amplification:
    attempts_total: Optional[float]
    attempts_retried: Optional[float]
    counter_ids: tuple[str, ...]
    failed_attempt_rate: Optional[float]  # failed attempts / all attempts (Section 17 item 4)
    internal_error_rate: Optional[float]  # failed attempts / user requests (Part I reading)
    attempts_per_failed_request: Optional[float]
    load_amplification: Optional[float]  # total / (total - retry)


@dataclass
class BlastRadius:
    services: list[str]
    routes: dict[str, int]  # route -> user-visible failures
    pods: list[str]
    user_visible_requests: int
    user_visible_errors: int
    user_visible_error_rate: Optional[float]
    excluded_failures: dict[str, int]  # rule -> failures removed (still real, reported separately)
    amplification: Amplification
    severity: str
    severity_reason: str
    notes: list[str] = field(default_factory=list)


def _counter(metrics: Iterable[MetricSample], name: str) -> Optional[MetricSample]:
    return next((m for m in metrics if m.name == name), None)


def amplification(indicator: IndicatorResult, metrics: list[MetricSample]) -> Amplification:
    total = _counter(metrics, "upstream_rq_total")
    retry = _counter(metrics, "upstream_rq_retry")
    ids = tuple(m.id for m in (total, retry) if m is not None)
    t = total.value if total else None
    r = retry.value if retry else None
    raw_err, raw_tot = indicator.raw_errors, indicator.raw_total
    return Amplification(
        attempts_total=t,
        attempts_retried=r,
        counter_ids=ids,
        failed_attempt_rate=raw_err / raw_tot if raw_tot else None,
        internal_error_rate=raw_err / indicator.user_total if indicator.user_total else None,
        attempts_per_failed_request=raw_err / indicator.user_errors if indicator.user_errors else None,
        load_amplification=t / (t - r) if t and r is not None and t > r else None,
    )


def assess(
    indicator: IndicatorResult,
    observations: list[RequestObservation],
    ladder: LadderResult,
    attribution: Attribution,
    metrics: list[MetricSample],
    evidence: EvidenceSet,
    context: ScenarioContext,
    slo: SLOConfig,
) -> BlastRadius:
    rules = slo.enabled_exclusions
    routes: Counter = Counter()
    for obs in observations:
        if not obs.is_success and not any(matches(r, obs) for r in rules):
            routes[obs.route] += 1

    services: list[str] = []
    target = attribution.target_service
    if attribution.kind == KIND_WORKLOAD:
        services = [target] if target else []
    else:
        callers = sorted({s.service for s in evidence.spans
                          if s.span_kind == "CLIENT" and s.is_error and s.upstream == target})
        services = ([target] if target else []) + [c for c in callers if c != target]
        if indicator.user_errors and slo.measured_at not in services:
            services.append(slo.measured_at)  # the edge is where users see it
    unknown = [s for s in services if context.services and s not in context.services]
    notes = [f"{s} is not in the service directory; kept as unknown for review" for s in unknown]

    excluded = {e.rule_id: e.removed_errors for e in indicator.exclusions if e.removed_errors}
    amp = amplification(indicator, metrics)
    pods = [attribution.workload] if attribution.workload else []
    severity, reason = _severity(indicator, ladder, attribution, excluded)

    return BlastRadius(
        services=services,
        routes=dict(routes.most_common()),
        pods=pods,
        user_visible_requests=indicator.user_total,
        user_visible_errors=indicator.user_errors,
        user_visible_error_rate=indicator.user_error_rate,
        excluded_failures=excluded,
        amplification=amp,
        severity=severity,
        severity_reason=reason,
        notes=notes,
    )


def _severity(indicator: IndicatorResult, ladder: LadderResult, attribution: Attribution,
              excluded: dict[str, int]) -> tuple[str, str]:
    if ladder.pages and indicator.user_errors > 0:
        tier = next(t for t in ladder.tiers if t.fires)
        return SEV1, (
            f"user-visible burn {tier.short.burn:.1f}x over {tier.short.label} and {tier.long.burn:.1f}x over "
            f"{tier.long.label} [{tier.long.basis}] meet the tier {tier.tier} page threshold of {tier.factor:g}x")
    # With every request excluded there is no user-visible traffic, so the burn rate is undefined, not zero.
    burn = ladder.single_window.burn
    below = (f"user-visible burn {burn:.2f}x is below every page threshold" if burn is not None
             else "no user-visible request remains in the window, so no burn rate can be measured")
    if attribution.kind == KIND_WORKLOAD and attribution.workload:
        return SEV2, f"degradation confined to one replica, {attribution.workload}; {below}"
    if excluded:
        rule, count = max(excluded.items(), key=lambda kv: kv[1])
        return SEV2, f"{count} failures confined to the subset removed by '{rule}'; {below}"
    if attribution.status == DECLINED and attribution.kind == KIND_UNKNOWN:
        return UNATTRIBUTED, "an anomaly was detected but the evidence does not support a specific cause"
    return SEV3, (f"anomaly with no page-level user impact (burn {ladder.single_window.burn:.2f}x)"
                  if ladder.single_window.burn is not None else "anomaly with no measured user impact")
