"""Fixture adapter: read the shipped compact scenario files (Appendix A.2).

This is the Anti-Corruption Layer for fixture telemetry: it expands compact
rows into named records, turns offsets into timezone-aware timestamps, and
normalises vendor metric names (envoy_cluster_upstream_* -> upstream_*)
while keeping the original name. Scenarios are found through index.json, so
a regenerated fixture set (another --seed) loads the same way.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Mapping, Optional

from chabagan.core.model import MetricSample, RequestObservation, TelemetrySet, Window

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_FIXTURES = REPO_ROOT / "pset_final" / "fixtures"

_ENVOY_PREFIXES = ("envoy_cluster_",)


def normalise_metric_name(name: str) -> str:
    for prefix in _ENVOY_PREFIXES:
        if name.startswith(prefix) and name[len(prefix):].startswith("upstream_"):
            return name[len(prefix):]
    return name


def _ts(text: str) -> datetime:
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise ValueError(f"timestamp {text!r} has no UTC offset")
    return value


@dataclass
class Scenario:
    id: str
    title: str
    path: Path
    reading: str  # "part1" or "corrected"
    telemetry: TelemetrySet
    raw: Mapping[str, Any]

    @property
    def context(self) -> Mapping[str, Any]:
        return self.raw.get("context", {})


def fixtures_dir(corrected: bool, base: Optional[Path] = None) -> Path:
    root = Path(base) if base else DEFAULT_FIXTURES
    return root / "corrected" if corrected else root


def list_scenarios(corrected: bool = False, base: Optional[Path] = None) -> list[dict]:
    index = fixtures_dir(corrected, base) / "index.json"
    with open(index, encoding="utf-8") as fh:
        return json.load(fh)["scenarios"]


def load_scenario(scenario_id: str, corrected: bool = False, base: Optional[Path] = None) -> Scenario:
    directory = fixtures_dir(corrected, base)
    entry = next((s for s in list_scenarios(corrected, base) if s["id"] == scenario_id), None)
    if entry is None:
        raise KeyError(f"unknown scenario {scenario_id!r} in {directory / 'index.json'}")
    path = directory / entry["file"]
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)

    start = _ts(data["window"]["start"])
    window = Window(start, _ts(data["window"]["end"]))

    req = data["request_observations"]
    columns = req["columns"]
    observations = []
    for n, row in enumerate(req["rows"], start=1):
        rec = dict(zip(columns, row))
        observations.append(
            RequestObservation(
                id=f"REQ-{n:05d}",
                timestamp=start + timedelta(seconds=rec["timestamp"]),
                route=rec["route"],
                service=rec["service"],
                outcome=rec["outcome"],
                attempt_number=int(rec["attempt_number"]),
                is_canary=bool(rec["is_canary"]),
                mesh_rejected=bool(rec["mesh_rejected"]),
                latency_ms=rec.get("latency_ms"),
            )
        )

    metrics = [
        MetricSample(
            id=m["id"],
            name=normalise_metric_name(m["name"]),
            labels={str(k): str(v) for k, v in m.get("labels", {}).items()},
            window_start=_ts(m["window_start"]),
            window_end=_ts(m["window_end"]),
            value=float(m["value"]),
            source_name=m["name"],
            kind=m.get("type", "counter"),
        )
        for m in data.get("metric_series", [])
    ]

    return Scenario(
        id=scenario_id,
        title=entry.get("title", data.get("title", "")),
        path=path,
        reading="corrected" if corrected else "part1",
        telemetry=TelemetrySet(window=window, observations=observations, metrics=metrics),
        raw=data,
    )
