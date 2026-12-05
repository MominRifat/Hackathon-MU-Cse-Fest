"""Multi-window multi-burn-rate ladder and the error budget (R1, Appendix C).

burn rate = observed error rate / (1 - objective)

A tier fires only when its long window AND its short window both burn at or
above the tier factor. When a window is longer than the data held, the gap is
filled by the configured policy and the result says so (Section 17 item 5).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from chabagan.core.durations import format_duration
from chabagan.core.indicator import PATH_METRICS, IndicatorResult
from chabagan.core.slo import FILL_CLEAN, FILL_SAME_RATE, SLOConfig

BASIS_MEASURED = "measured"
BASIS_COUNTER = "whole-window counter"


@dataclass(frozen=True)
class WindowBurn:
    seconds: float
    total: float
    errors: float
    error_rate: Optional[float]
    burn: Optional[float]
    basis: str  # "measured" or the fill policy used

    @property
    def label(self) -> str:
        return format_duration(self.seconds)


@dataclass(frozen=True)
class TierResult:
    tier: int
    factor: float
    action: str
    long: WindowBurn
    short: WindowBurn

    @property
    def evaluable(self) -> bool:
        """A tier is "sustained over both windows". The long window may be filled by the
        stated assumption (Section 17 item 5), but the short window must be held: five
        minutes of data cannot show a burn sustained over 30 minutes. Scenario B at 7x
        is therefore below the page threshold, as the statement's Appendix C works out."""
        return self.short.basis in (BASIS_MEASURED, BASIS_COUNTER)

    @property
    def fires(self) -> bool:
        return (
            self.evaluable
            and self.long.burn is not None
            and self.short.burn is not None
            and self.long.burn >= self.factor
            and self.short.burn >= self.factor
        )


@dataclass(frozen=True)
class LadderResult:
    objective: float
    fill_policy: str
    single_window: WindowBurn
    tiers: tuple[TierResult, ...]

    @property
    def fired(self) -> tuple[TierResult, ...]:
        return tuple(t for t in self.tiers if t.fires)

    @property
    def pages(self) -> bool:
        return any(t.fires and t.action == "page" for t in self.tiers)

    @property
    def highest_tier(self) -> Optional[int]:
        fired = self.fired
        return min(t.tier for t in fired) if fired else None


@dataclass(frozen=True)
class BudgetResult:
    objective: float
    window_days: float
    expected_requests: float
    allowed_failures: float
    failures_charged: int
    consumed_fraction: Optional[float]
    remaining_fraction: Optional[float]
    assumption: str


def burn_rate(error_rate: Optional[float], slo: SLOConfig) -> Optional[float]:
    if error_rate is None:
        return None
    return error_rate / slo.error_budget_fraction


def _window(result: IndicatorResult, seconds: float, slo: SLOConfig) -> WindowBurn:
    span = result.window.seconds
    if seconds <= span:
        if result.path == PATH_METRICS:
            # One counter value covers the whole window; it cannot be split.
            total, errors = result.user_total, result.user_errors
            basis = BASIS_MEASURED if seconds == span else BASIS_COUNTER
        else:
            cutoff = result.window.end.timestamp() - seconds
            pts = [p for p in result.points if p.timestamp.timestamp() >= cutoff]
            total = sum(p.total for p in pts)
            errors = sum(p.errors for p in pts)
            basis = BASIS_MEASURED
    else:
        total_span, errors_span = result.user_total, result.user_errors
        if slo.long_window_fill == FILL_SAME_RATE:
            total = total_span * seconds / span
            errors = errors_span * seconds / span
        elif slo.long_window_fill == FILL_CLEAN:
            total = total_span * seconds / span
            errors = errors_span
        else:  # guarded by SLOConfig validation
            raise ValueError(slo.long_window_fill)
        basis = slo.long_window_fill
    rate = None if total <= 0 else errors / total
    return WindowBurn(seconds, total, errors, rate, burn_rate(rate, slo), basis)


def evaluate_ladder(result: IndicatorResult, slo: SLOConfig) -> LadderResult:
    single = _window(result, result.window.seconds, slo)
    tiers = tuple(
        TierResult(
            tier=t.tier,
            factor=t.factor,
            action=t.action,
            long=_window(result, t.long_seconds, slo),
            short=_window(result, t.short_seconds, slo),
        )
        for t in sorted(slo.ladder, key=lambda t: t.tier)
    )
    return LadderResult(slo.objective, slo.long_window_fill, single, tiers)


def error_budget(result: IndicatorResult, slo: SLOConfig) -> BudgetResult:
    """Budget for the objective's window, assuming the observed user-visible rate.

    Appendix C: 100 rps over 30 days is 259,200,000 requests; at 99.9% the
    budget is 259,200 failures; 4,260 failures consume 1.64% of it.
    """
    span = result.window.seconds
    rate_per_second = result.user_total / span if span > 0 else 0.0
    expected = rate_per_second * slo.window_days * 86400
    allowed = expected * slo.error_budget_fraction
    consumed = None if allowed <= 0 else result.user_errors / allowed
    remaining = None if consumed is None else max(0.0, 1.0 - consumed)
    return BudgetResult(
        objective=slo.objective,
        window_days=slo.window_days,
        expected_requests=expected,
        allowed_failures=allowed,
        failures_charged=result.user_errors,
        consumed_fraction=consumed,
        remaining_fraction=remaining,
        assumption=(
            f"traffic over {slo.window_days:g} days assumed at the observed user-visible rate "
            f"of {rate_per_second:.2f} requests/s"
        ),
    )
