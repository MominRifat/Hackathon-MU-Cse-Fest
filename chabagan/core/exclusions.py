"""Exclusion rules as composable Specifications (statement R1, Section 19).

A rule's ``match`` maps observation attributes to expected values:

    is_canary: true            equality
    attempt_number_gt: 1       greater than
    attempt_number_lt: 3       less than
    route_in: [/a, /b]         membership

An attribute that does not exist on the observation is a configuration error
and raises, rather than silently matching nothing (Section 8: unknown
identifiers are never quietly accepted).
"""
from __future__ import annotations

from typing import Mapping

from chabagan.core.model import MetricSample, RequestObservation
from chabagan.core.slo import ExclusionRule

_FIELDS = set(RequestObservation.__dataclass_fields__)


def _split(key: str) -> tuple[str, str]:
    for suffix in ("_gt", "_lt", "_in"):
        if key.endswith(suffix) and key[: -len(suffix)] in _FIELDS:
            return key[: -len(suffix)], suffix
    return key, "_eq"


def validate_rule(rule: ExclusionRule) -> None:
    if not rule.match:
        raise ValueError(f"exclusion {rule.id!r} has an empty match")
    for key in rule.match:
        name, _ = _split(key)
        if name not in _FIELDS:
            raise ValueError(f"exclusion {rule.id!r}: unknown observation field {name!r}")


def matches(rule: ExclusionRule, obs: RequestObservation) -> bool:
    for key, expected in rule.match.items():
        name, op = _split(key)
        actual = getattr(obs, name)
        if op == "_eq" and actual != expected:
            return False
        if op == "_gt" and not actual > expected:
            return False
        if op == "_lt" and not actual < expected:
            return False
        if op == "_in" and actual not in expected:
            return False
    return True


def metric_matches(selector: Mapping[str, str], sample: MetricSample) -> bool:
    return all(str(sample.labels.get(k)) == str(v) for k, v in selector.items())


def describe(rule: ExclusionRule) -> str:
    if rule.description:
        return rule.description
    parts = []
    for key, value in rule.match.items():
        name, op = _split(key)
        symbol = {"_eq": "=", "_gt": ">", "_lt": "<", "_in": " in "}[op]
        parts.append(f"{name}{symbol}{value}")
    return " and ".join(parts)
