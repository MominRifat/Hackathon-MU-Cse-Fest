"""The user-visible service level indicator, computed two independent ways (R1).

Request path: walk each request observation and apply the exclusion rules.
Metric path:  read the edge counters and subtract the series each rule selects.

Both paths report, per exclusion rule, how many requests it removed and the
indicator the platform would have computed without that rule, so a reviewer
can disagree with a rule and see the consequence (statement R1).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Optional

from chabagan.core.exclusions import describe, matches, metric_matches, validate_rule
from chabagan.core.model import MetricSample, RequestObservation, Window
from chabagan.core.slo import SLOConfig

PATH_REQUESTS = "requests"
PATH_METRICS = "metrics"

TOTAL_METRIC = "http_requests_total"
ERRORS_METRIC = "http_requests_errors_total"


@dataclass(frozen=True)
class CountPoint:
    """Included (user-visible) requests and failures at one moment."""

    timestamp: datetime
    total: int
    errors: int


@dataclass(frozen=True)
class ExclusionReport:
    rule_id: str
    description: str
    enabled: bool
    removed_requests: int
    removed_errors: int
    error_rate_without_rule: Optional[float]
    note: str = ""


@dataclass
class IndicatorResult:
    path: str
    service: str
    objective: float
    window: Window
    raw_total: int
    raw_errors: int
    user_total: int
    user_errors: int
    exclusions: list[ExclusionReport]
    points: list[CountPoint] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def raw_error_rate(self) -> Optional[float]:
        return _rate(self.raw_errors, self.raw_total)

    @property
    def user_error_rate(self) -> Optional[float]:
        return _rate(self.user_errors, self.user_total)

    @property
    def indicator(self) -> Optional[float]:
        """The SLI itself: successful user-visible requests / user-visible requests."""
        rate = self.user_error_rate
        return None if rate is None else 1.0 - rate

    def exclusion(self, rule_id: str) -> ExclusionReport:
        for report in self.exclusions:
            if report.rule_id == rule_id:
                return report
        raise KeyError(f"unknown exclusion rule {rule_id!r}")


def _rate(errors: float, total: float) -> Optional[float]:
    return None if total <= 0 else errors / total


# --------------------------------------------------------------------------- request path


def _request_counts(observations: list[RequestObservation], slo: SLOConfig):
    """Return (removed per rule, removed errors per rule, included points).

    An observation is charged to the first enabled rule that matches it, in
    configuration order, so the per-rule counts add up to the total removed.
    """
    rules = slo.enabled_exclusions
    removed = {r.id: 0 for r in slo.exclusions}
    removed_err = {r.id: 0 for r in slo.exclusions}
    buckets: dict[datetime, list[int]] = {}
    for obs in observations:
        hit = next((r for r in rules if matches(r, obs)), None)
        if hit is not None:
            removed[hit.id] += 1
            removed_err[hit.id] += 0 if obs.is_success else 1
            continue
        bucket = buckets.setdefault(obs.timestamp, [0, 0])
        bucket[0] += 1
        bucket[1] += 0 if obs.is_success else 1
    points = [CountPoint(ts, t, e) for ts, (t, e) in sorted(buckets.items())]
    return removed, removed_err, points


def compute_from_requests(
    observations: Iterable[RequestObservation], window: Window, slo: SLOConfig
) -> IndicatorResult:
    for rule in slo.exclusions:
        validate_rule(rule)
    obs = [o for o in observations if window.start <= o.timestamp <= window.end]
    raw_total = len(obs)
    raw_errors = sum(0 if o.is_success else 1 for o in obs)

    removed, removed_err, points = _request_counts(obs, slo)
    user_total = sum(p.total for p in points)
    user_errors = sum(p.errors for p in points)

    reports = []
    for rule in slo.exclusions:
        if rule.enabled:
            _, _, alt_points = _request_counts(obs, slo.without_rule(rule.id))
            alt_rate = _rate(sum(p.errors for p in alt_points), sum(p.total for p in alt_points))
        else:
            alt_rate = _rate(user_errors, user_total)
        reports.append(
            ExclusionReport(
                rule_id=rule.id,
                description=describe(rule),
                enabled=rule.enabled,
                removed_requests=removed[rule.id],
                removed_errors=removed_err[rule.id],
                error_rate_without_rule=alt_rate,
                note="" if rule.enabled else "rule disabled in configuration",
            )
        )

    return IndicatorResult(
        path=PATH_REQUESTS,
        service=slo.service,
        objective=slo.objective,
        window=window,
        raw_total=raw_total,
        raw_errors=raw_errors,
        user_total=user_total,
        user_errors=user_errors,
        exclusions=reports,
        points=points,
    )


# --------------------------------------------------------------------------- metric path


def _edge_series(metrics: Iterable[MetricSample], name: str, slo: SLOConfig) -> list[MetricSample]:
    return [
        m
        for m in metrics
        if m.name == name
        and m.labels.get("source") == slo.measured_at
        and m.labels.get("service", slo.service) == slo.service
    ]


_BASE_LABELS = {"service", "source"}


def _aggregate(series: list[MetricSample]) -> tuple[float, list[str]]:
    """Total of a counter family that may be split by one extra dimension.

    Prefer the series with no extra labels (the aggregate). If the source only
    publishes a split (for example by status code), add up the split.
    """
    if not series:
        return 0.0, []
    plain = [s for s in series if set(s.labels) <= _BASE_LABELS]
    if plain:
        return sum(s.value for s in plain), [s.id for s in plain]
    groups: dict[frozenset, list[MetricSample]] = {}
    for s in series:
        groups.setdefault(frozenset(set(s.labels) - _BASE_LABELS), []).append(s)
    best = max(groups.values(), key=len)
    return sum(s.value for s in best), [s.id for s in best]


def _metric_counts(metrics: list[MetricSample], slo: SLOConfig):
    totals = _edge_series(metrics, TOTAL_METRIC, slo)
    errors = _edge_series(metrics, ERRORS_METRIC, slo)
    raw_total, total_ids = _aggregate(totals)
    raw_errors, error_ids = _aggregate(errors)

    removed: dict[str, int] = {}
    removed_err: dict[str, int] = {}
    notes: dict[str, str] = {}
    evidence = list(total_ids) + list(error_ids)
    user_total, user_errors = raw_total, raw_errors
    for rule in slo.exclusions:
        removed[rule.id] = removed_err[rule.id] = 0
        if not rule.enabled:
            continue
        if not rule.metric_match:
            notes[rule.id] = (
                "edge request counters count each user request once; "
                "retried attempts are not in these series, so nothing is removed on this path"
                if any(k.startswith("attempt_number") for k in rule.match)
                else "no metric selector configured for this rule"
            )
            continue
        sel_total = [s for s in totals if metric_matches(rule.metric_match, s)]
        sel_err = [s for s in errors if metric_matches(rule.metric_match, s)]
        err_n = sum(s.value for s in sel_err)
        # An excluded failure is also an excluded request: when the source only
        # splits the error counter (e.g. status=429), the request count removed
        # equals the failures removed.
        tot_n = max(sum(s.value for s in sel_total), err_n)
        removed[rule.id], removed_err[rule.id] = int(tot_n), int(err_n)
        user_total -= tot_n
        user_errors -= err_n
        evidence += [s.id for s in sel_total + sel_err]
    return int(raw_total), int(raw_errors), int(user_total), int(user_errors), removed, removed_err, notes, evidence


def compute_from_metrics(metrics: Iterable[MetricSample], window: Window, slo: SLOConfig) -> IndicatorResult:
    for rule in slo.exclusions:
        validate_rule(rule)
    ms = list(metrics)
    raw_total, raw_errors, user_total, user_errors, removed, removed_err, notes, evidence = _metric_counts(ms, slo)

    reports = []
    for rule in slo.exclusions:
        if rule.enabled:
            alt = _metric_counts(ms, slo.without_rule(rule.id))
            alt_rate = _rate(alt[3], alt[2])
        else:
            alt_rate = _rate(user_errors, user_total)
        reports.append(
            ExclusionReport(
                rule_id=rule.id,
                description=describe(rule),
                enabled=rule.enabled,
                removed_requests=removed[rule.id],
                removed_errors=removed_err[rule.id],
                error_rate_without_rule=alt_rate,
                note=notes.get(rule.id, "" if rule.enabled else "rule disabled in configuration"),
            )
        )

    result_notes = []
    if raw_total == 0:
        result_notes.append(f"no {TOTAL_METRIC} series for {slo.service} at {slo.measured_at}")
    return IndicatorResult(
        path=PATH_METRICS,
        service=slo.service,
        objective=slo.objective,
        window=window,
        raw_total=raw_total,
        raw_errors=raw_errors,
        user_total=user_total,
        user_errors=user_errors,
        exclusions=reports,
        # A counter over the whole window is one point at the window end.
        points=[CountPoint(window.end, user_total, user_errors)] if user_total else [],
        evidence_ids=sorted(set(evidence)),
        notes=result_notes,
    )


@dataclass(frozen=True)
class PathAgreement:
    agree: bool
    detail: str


def compare_paths(a: IndicatorResult, b: IndicatorResult) -> PathAgreement:
    """The two paths must give the same user-visible counts; a mismatch is evidence too."""
    if (a.user_total, a.user_errors) == (b.user_total, b.user_errors):
        return PathAgreement(True, f"both paths: {a.user_errors} / {a.user_total}")
    return PathAgreement(
        False,
        f"{a.path} path {a.user_errors} / {a.user_total} vs "
        f"{b.path} path {b.user_errors} / {b.user_total}",
    )
