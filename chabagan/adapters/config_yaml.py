"""Load config/slo.yaml into core SLOConfig objects (an adapter: it knows YAML)."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Optional

import yaml

from chabagan.core.durations import parse_duration
from chabagan.core.slo import BurnTier, ExclusionRule, SLOConfig

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "config" / "slo.yaml"


def load_raw(path: Optional[Path] = None) -> Mapping[str, Any]:
    with open(path or DEFAULT_PATH, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{path or DEFAULT_PATH}: expected a mapping at the top level")
    return data


def build_slo(raw: Mapping[str, Any], service: str) -> SLOConfig:
    services = raw.get("services") or {}
    if service not in services:
        raise KeyError(f"unknown service {service!r}: not in the SLO configuration")
    svc = services[service]
    if not svc.get("edge_path", False):
        raise ValueError(f"{service} is off the edge request path; it has no user-visible indicator")

    exclusions = tuple(
        ExclusionRule(
            id=str(e["id"]),
            enabled=bool(e.get("enabled", True)),
            match=dict(e["match"]),
            metric_match={str(k): str(v) for k, v in (e.get("metric_match") or {}).items()} or None,
            description=str(e.get("description", "")),
        )
        for e in raw.get("exclusions") or []
    )
    ladder = tuple(
        BurnTier(
            tier=int(t["tier"]),
            long_seconds=parse_duration(t["long"]),
            short_seconds=parse_duration(t["short"]),
            factor=float(t["factor"]),
            action=str(t.get("action", "page")),
        )
        for t in raw.get("burn_rate_ladder") or []
    )
    if not ladder:
        raise ValueError("burn_rate_ladder is empty")
    return SLOConfig(
        service=service,
        objective=float(svc["objective"]),
        window_days=float(svc.get("window_days", 30)),
        exclusions=exclusions,
        ladder=ladder,
        long_window_fill=str(raw.get("long_window_fill", "assume_same_rate")),
        measured_at=str(svc.get("measured_at", "gateway-edge")),
        budgeting_method=str(svc.get("budgeting_method", "occurrences")),
    )


def load_slo(service: str = "payments-api", path: Optional[Path] = None) -> SLOConfig:
    return build_slo(load_raw(path), service)


def load_slis(path: Optional[Path] = None):
    """The Part II indicators (R8) from the `slis:` section, as core SliSpec objects."""
    from chabagan.core.slo72 import SliSpec
    from chabagan.core.telemetry import Selector

    raw = load_raw(path)
    specs = []
    for s in raw.get("slis") or []:
        sel = lambda key, s=s: tuple(Selector.parse(x) for x in s.get(key) or ())  # noqa: E731
        specs.append(SliSpec(
            id=str(s["id"]), service=str(s["service"]), kind=str(s.get("kind", "availability")),
            description=str(s.get("description", "")), good=sel("good"), bad=sel("bad"), total=sel("total"),
            objective=float(s.get("objective", 0.999)), method=str(s.get("method", "occurrences")),
            slice_good_ratio=float(s.get("slice_good_ratio", 0.95)), min_events=int(s.get("min_events", 0)),
            onset_ratio=float(s.get("onset_ratio", 0.0))))
    ladder = build_slo(raw, "payments-api").ladder
    return tuple(specs), ladder
