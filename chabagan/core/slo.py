"""Service level objective configuration (statement R1, Section 10).

Every value here comes from configuration (config/slo.yaml) through an
adapter; nothing is a constant in code. Changing the objective recomputes
the indicator, budget, burn rate and tiers from the same stored data.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Mapping, Optional

# How a long window that is longer than the observed data is filled.
# Statement Section 17 item 5: a 5-minute fixture has no long window, so the
# platform must state which assumption it used.
FILL_SAME_RATE = "assume_same_rate"  # Part I reading: the observed rate held
FILL_CLEAN = "assume_clean"  # Section 17 reading: the unobserved time was healthy
FILL_POLICIES = (FILL_SAME_RATE, FILL_CLEAN)


@dataclass(frozen=True)
class ExclusionRule:
    """A Specification that removes observations from the user-visible indicator.

    ``match`` applies to request observations; ``metric_match`` applies to
    metric series labels, so the same rule works on both telemetry paths.
    """

    id: str
    enabled: bool
    match: Mapping[str, object]
    metric_match: Optional[Mapping[str, str]] = None
    description: str = ""


@dataclass(frozen=True)
class BurnTier:
    tier: int
    long_seconds: float
    short_seconds: float
    factor: float
    action: str = "page"


@dataclass(frozen=True)
class SLOConfig:
    service: str
    objective: float
    window_days: float
    exclusions: tuple[ExclusionRule, ...]
    ladder: tuple[BurnTier, ...]
    long_window_fill: str = FILL_SAME_RATE
    measured_at: str = "gateway-edge"
    budgeting_method: str = "occurrences"
    extra: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0 < self.objective < 1:
            raise ValueError(f"objective must be between 0 and 1 (exclusive), got {self.objective}")
        if self.window_days <= 0:
            raise ValueError("window_days must be positive")
        if self.long_window_fill not in FILL_POLICIES:
            raise ValueError(
                f"long_window_fill must be one of {FILL_POLICIES}, got {self.long_window_fill!r}"
            )
        ids = [rule.id for rule in self.exclusions]
        if len(ids) != len(set(ids)):
            raise ValueError("exclusion rule ids must be unique")
        for tier in self.ladder:
            if tier.short_seconds >= tier.long_seconds:
                raise ValueError(f"tier {tier.tier}: short window must be shorter than long window")

    @property
    def error_budget_fraction(self) -> float:
        """The failure fraction the objective permits, e.g. 0.001 for 99.9%."""
        return 1.0 - self.objective

    @property
    def enabled_exclusions(self) -> tuple[ExclusionRule, ...]:
        return tuple(rule for rule in self.exclusions if rule.enabled)

    def with_objective(self, objective: float) -> "SLOConfig":
        return _replace(self, objective=objective)

    def with_fill(self, fill: str) -> "SLOConfig":
        return _replace(self, long_window_fill=fill)

    def without_rule(self, rule_id: str) -> "SLOConfig":
        rules = tuple(
            ExclusionRule(r.id, False, r.match, r.metric_match, r.description) if r.id == rule_id else r
            for r in self.exclusions
        )
        return _replace(self, exclusions=rules)


def _replace(cfg: SLOConfig, **changes: object) -> SLOConfig:
    return replace(cfg, **changes)
