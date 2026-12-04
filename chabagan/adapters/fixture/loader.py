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

from chabagan.core.evidence import ChangeEvent, EvidenceSet, LogLine, ScenarioContext, ServiceInfo, TraceSpan
from chabagan.core.model import MetricSample, RequestObservation, TelemetrySet, Window

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_FIXTURES = REPO_ROOT / "pset_final" / "fixtures"

_ENVOY_PREFIXES = ("envoy_cluster_",)


def normalise_metric_name(name: str) -> str:
    """envoy_cluster_upstream_cx_overflow -> upstream_cx_overflow (Prometheus vs Envoy stat names)."""
    for prefix in _ENVOY_PREFIXES:
        if name.startswith(prefix):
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
    evidence: EvidenceSet
    scenario_context: ScenarioContext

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
    return parse_scenario(data, scenario_id, entry.get("title", data.get("title", "")), path,
                          "corrected" if corrected else "part1")


def parse_scenario(data: Mapping[str, Any], scenario_id: str, title: str, path: Path, reading: str) -> Scenario:
    """One compact scenario document (Appendix A.2 shape) as typed records. Shared by the shipped
    fixtures and by documents an operator supplies (adapters/custom_source.py)."""
    start = _ts(data["window"]["start"])
    window = Window(start, _ts(data["window"]["end"]))

    req = data["request_observations"]
    columns = req["columns"]
    observations = []
    for n, row in enumerate(req["rows"], start=1):
        rec = dict(zip(columns, row, strict=False))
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

    evidence = load_evidence(data)
    return Scenario(
        id=scenario_id,
        title=title,
        path=path,
        reading=reading,
        telemetry=TelemetrySet(window=window, observations=observations, metrics=metrics),
        raw=data,
        evidence=evidence,
        scenario_context=load_context(data.get("context", {}), window),
    )


def _opt_ts(text: Optional[str]) -> Optional[datetime]:
    return _ts(text) if text else None


def load_evidence(data: Mapping[str, Any]) -> EvidenceSet:
    logs = [
        LogLine(
            id=ln["id"],
            timestamp=_ts(ln["timestamp"]),
            service=ln["service"],
            level=ln.get("level", "info"),
            message=ln.get("message", ""),
            trace_id=ln.get("trace_id"),
            response_flags=ln.get("response_flags"),
            upstream_cluster=ln.get("upstream_cluster"),
            reporter=ln.get("reporter"),
            request_id=ln.get("request_id"),
        )
        for ln in data.get("log_lines", [])
    ]
    spans = [
        TraceSpan(
            id=s["id"],
            trace_id=s["trace_id"],
            span_id=s["span_id"],
            parent_span_id=s.get("parent_span_id"),
            service=s["service"],
            span_kind=s["span_kind"],
            status_code=s.get("status_code", "UNSET"),
            attributes=dict(s.get("attributes", {})),
        )
        for s in data.get("trace_spans", [])
    ]
    changes = [
        ChangeEvent(
            id=c["id"],
            source="git",
            repository=c.get("repository"),
            path=c.get("path"),
            object_kind=c["object_kind"],
            object_name=c["object_name"],
            field=c["field"],
            previous_value=None if c.get("previous_value") is None else str(c["previous_value"]),
            current_value=None if c.get("current_value") is None else str(c["current_value"]),
            commit_sha=c.get("commit_sha"),
            author=c.get("author"),
            message=c.get("message", ""),
            committed_at=_ts(c["committed_at"]),
            merged_at=_opt_ts(c.get("merged_at")),
            synced_at=_opt_ts(c.get("synced_at")),
            declared_emergency=c.get("is_emergency"),
        )
        for c in data.get("config_revisions", [])
    ]
    changes += _platform_changes(data.get("context", {}), changes)
    return EvidenceSet(logs=logs, spans=spans, changes=changes)


def _platform_changes(ctx: Mapping[str, Any], git: list[ChangeEvent]) -> list[ChangeEvent]:
    """A remediation the platform already applied is itself a change event (scenario H)."""
    attempt = ctx.get("remediation_attempt")
    if not attempt:
        return []
    kind, _, name = str(attempt.get("target", "")).partition("/")
    on_object = sorted((c for c in git if c.object_kind == kind and c.object_name == name),
                       key=lambda c: c.committed_at)
    if not on_object:
        return []
    last = on_object[-1]
    return [ChangeEvent(
        id="PLATFORM-REMEDIATION-1",
        source="platform",
        object_kind=kind,
        object_name=name,
        field=last.field,
        previous_value=last.current_value,
        current_value=str(attempt.get("applied_value")),
        committed_at=_ts(attempt["at"]),
        author="cha-bagan-ops (platform)",
        message=f"{attempt.get('action')}: {attempt.get('note', '')}".strip(),
    )]


def load_context(ctx: Mapping[str, Any], window: Window) -> ScenarioContext:
    services = {
        s["id"]: ServiceInfo(s["id"], s.get("owner", "unknown"), bool(s.get("edge_path", False)))
        for s in ctx.get("services", [])
    }
    return ScenarioContext(
        services=services,
        decision_time=_opt_ts(ctx.get("decision_time")) or window.end,
        emergency_pattern=ctx.get("declared_emergency_pattern"),
        human_principals=tuple(ctx.get("human_principals", [])),
        controllers=tuple(ctx.get("controllers", [])),
        pods=dict(ctx.get("pods", {})),
        canary_routes=tuple(ctx.get("active_canary_routes", [])),
    )
