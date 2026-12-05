"""ScenarioSource for telemetry an operator supplies (CUSTOM-<n>), in front of the shipped fixtures.

Two ways in, both ending in the same compact document the fixture loader reads (Appendix A.2 shape),
so the indicator, attribution, safety chain and remediation run on it exactly as on a fixture:

- a document: the operator's own request observations, metric series, log lines, trace spans and
  configuration revisions;
- a summary: a few stated facts (how many requests, how many failed, how the failures looked at the
  proxy, which change went out). The records are written out from those facts and nothing else: no
  replica count, pod or controller is added that the operator did not state. The document keeps the
  summary under "input" and is marked "source": "operator-input".

Nothing here decides anything: which mechanism it is, whether a change is the cause, the severity and
the plan all come from the core, from the records.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Mapping, Optional

from chabagan.adapters.fixture.loader import parse_scenario
from chabagan.core.analysis import ScenarioBundle
from chabagan.core.errors import InvalidInput, NotFound
from chabagan.core.ports import Clock

PREFIX = "CUSTOM-"
MAX_REQUESTS = 200_000
COLUMNS = ["timestamp", "route", "service", "outcome", "attempt_number", "is_canary", "mesh_rejected", "latency_ms"]

# How the failing requests looked at the proxy -> (response flag, HTTP status, phrase the proxy logs).
FAILURES: dict[str, tuple[Optional[str], int, str]] = {
    "pool_overflow": ("UO", 503, "upstream connect error or disconnect/reset before headers. reset reason: overflow"),
    "no_healthy_upstream": ("UH", 503, "no healthy upstream"),
    "timeout": ("UT", 504, "upstream request timeout"),
    "rate_limited": ("RL", 429, "local_rate_limited"),
    "retries": ("URX", 503, "retry exhausted"),
    "pod_crash": ("UC", 503, "upstream connect error: connection termination"),
    "upstream_error": ("-", 503, "upstream returned 503"),
    "canary": ("-", 503, "upstream returned 503"),
    "unknown": (None, 503, ""),
}
_NAME = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$")


def custom_id(scenario_id: Any) -> bool:
    return isinstance(scenario_id, str) and scenario_id.startswith(PREFIX)


def _bad(message: str, detail: str) -> InvalidInput:
    return InvalidInput(message, detail=detail)


def _int(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or int(value) != value:
        raise _bad(f"{name} must be a whole number", f"give {name} between {low} and {high}")
    if not low <= int(value) <= high:
        raise _bad(f"{name} must be between {low} and {high}", f"got {value}")
    return int(value)


def _name(value: Any, name: str) -> str:
    text = str(value or "").strip()
    if not _NAME.match(text):
        raise _bad(f"{name} must be a service or object name", "lower-case letters, digits, '-' and '.', e.g. "
                   "ledger-service")
    return text


def build_document(summary: Mapping[str, Any], end: datetime, service: str, edge: str) -> dict:
    """The compact document for a summary. `end` is the end of the observed window (timezone-aware)."""
    kind = str(summary.get("failure") or "unknown")
    if kind not in FAILURES:
        raise _bad(f"unknown failure type {kind!r}", "one of: " + ", ".join(FAILURES))
    flag, status, phrase = FAILURES[kind]
    total = _int(summary.get("total_requests"), "total_requests", 1, MAX_REQUESTS)
    failed = _int(summary.get("failed_requests"), "failed_requests", 0, total)
    other = _int(summary.get("other_failed", 0) or 0, "other_failed", 0, total - failed)
    minutes = _int(summary.get("window_minutes", 5) or 5, "window_minutes", 1, 60)
    retries = _int(summary.get("retry_attempts", 2) or 2, "retry_attempts", 1, 5)
    if kind not in ("canary", "rate_limited") and other:
        raise _bad("other_failed only applies to canary and rate_limited",
                   "for other failure types put every failure in failed_requests")
    upstream = _name(summary.get("upstream") or "ledger-service", "upstream")
    route = str(summary.get("route") or "/v1/payments/charge")
    pod = str(summary.get("pod") or "").strip()
    if kind == "pod_crash" and not pod:
        raise _bad("pod is required for a pod_crash failure", "name the failing pod, e.g. payments-api-7d9f-x4k2p")
    if total + (failed * retries if kind == "retries" else 0) > MAX_REQUESTS:
        raise _bad("too many attempts to write out", f"keep requests plus retried attempts under {MAX_REQUESTS}")

    seconds = minutes * 60
    start = end - timedelta(seconds=seconds)
    iso = lambda t: t.isoformat()  # noqa: E731
    change = summary.get("change") or None
    revisions, first = [], 0
    if change:
        for key in ("object_kind", "object_name", "field"):
            if not str(change.get(key) or "").strip():
                raise _bad(f"change.{key} is required", "a change names the object, the field and both values")
        ago = float(change.get("minutes_ago", 0) or 0)
        if ago < 0:
            raise _bad("change.minutes_ago cannot be negative", "how long before the end of the window it went out")
        at = end - timedelta(minutes=ago)
        if start < at < end:  # the change landed inside the window: failures begin with it
            first = int(total * (at - start).total_seconds() / seconds)
        revisions.append({
            "id": "CFG-U1", "repository": str(change.get("repository") or "infra/mesh"),
            "path": str(change.get("path") or f"{str(change['object_kind']).lower()}s/{change['object_name']}.yaml"),
            "object_kind": str(change["object_kind"]).strip(), "object_name": str(change["object_name"]).strip(),
            "field": str(change["field"]).strip(),
            "previous_value": None if change.get("previous_value") in (None, "") else str(change["previous_value"]),
            "current_value": None if change.get("current_value") in (None, "") else str(change["current_value"]),
            "commit_sha": str(change.get("commit_sha") or "").strip() or None,
            "author": str(change.get("author") or "").strip() or None, "committed_at": iso(at),
            "message": str(change.get("message") or ""), "is_emergency": False})

    # ---- request observations: failures spread evenly from the onset to the end of the window
    bad_total = failed + other
    if total - first < bad_total:
        first = total - bad_total
    span = max(total - first, 1)
    rows = []
    seen = 0
    for i in range(total):
        t = min(seconds - 1, i * seconds // total)
        j = i - first
        fails = j >= 0 and (j + 1) * bad_total // span > j * bad_total // span
        if not fails:
            rows.append([t, route, service, "success", 1, False, False, 40])
            continue
        seen += 1
        excluded = seen * failed // max(bad_total, 1) > (seen - 1) * failed // max(bad_total, 1)
        rows.append([t, route, service, "error", 1, kind == "canary" and excluded,
                     kind == "rate_limited" and excluded, 40])
        if kind == "retries":
            rows.extend([t, route, service, "error", n + 2, False, False, 40] for n in range(retries))

    # ---- metric series: the edge counters, and the mesh counter the stated failure mode is counted by
    cluster = f"outbound|8080||{upstream}.payments.svc.cluster.local"
    metrics: list[dict] = []

    def met(name: str, labels: dict, value: float) -> None:
        metrics.append({"id": f"MET-U{len(metrics) + 1}", "name": name, "labels": labels,
                        "window_start": iso(start), "window_end": iso(end), "value": value})

    base = {"service": service, "source": edge}
    met("http_requests_total", base, total)
    if kind == "canary":
        met("http_requests_total", {**base, "rollout": "canary"}, failed)
        met("http_requests_total", {**base, "rollout": "stable"}, total - failed)
        met("http_requests_errors_total", {**base, "rollout": "canary"}, failed)
        met("http_requests_errors_total", {**base, "rollout": "stable"}, other)
        met("http_requests_errors_total", base, failed + other)
    elif kind == "rate_limited":
        met("http_requests_errors_total", {**base, "status": "429"}, failed)
        met("http_requests_errors_total", {**base, "status": "503"}, other)
        met("envoy_http_local_rate_limited", {"workload": edge}, failed)
    else:
        met("http_requests_errors_total", base, failed)
    if failed and flag in ("UO", "UH", "UT", "URX"):
        met("istio_requests_total", {"reporter": "source", "source_workload": service,
                                     "destination_service": upstream, "response_code": str(status),
                                     "response_flags": flag}, failed)
    if failed and kind == "pod_crash":
        met("istio_requests_total", {"reporter": "destination", "destination_service": service, "pod": pod,
                                     "response_code": str(status), "response_flags": flag}, failed)
    if failed and kind == "retries":
        met("envoy_cluster_upstream_rq_total", {"cluster": cluster, "workload": service}, total + failed * retries)
        met("envoy_cluster_upstream_rq_retry", {"cluster": cluster, "workload": service}, failed * retries)

    # ---- one log line and one trace per stated failure mode (what the proxy writes for that flag)
    logs: list[dict] = []
    spans: list[dict] = []
    at_log = iso(end - timedelta(seconds=min(60, seconds // 2)))

    omit_logs = bool(summary.get("omit_logs", False))
    omit_traces = bool(summary.get("omit_traces", False))

    def log(svc: str, level: str, body: dict, trace: Optional[str] = "tr-u01") -> None:
        if omit_logs:
            return
        logs.append({"id": f"LOG-U{len(logs) + 1}", "timestamp": at_log, "service": svc, "level": level,
                     "message": json.dumps(body, separators=(",", ":")), "trace_id": None if omit_traces else trace})

    def spn(span_id: str, parent: Optional[str], svc: str, span_kind: str, attrs: dict) -> None:
        if omit_traces:
            return
        spans.append({"id": f"SPN-U{len(spans) + 1}", "trace_id": "tr-u01", "span_id": span_id,
                      "parent_span_id": parent, "service": svc, "span_kind": span_kind, "status_code": "ERROR",
                      "attributes": attrs})

    code = {"http.response.status_code": status}
    if failed and kind in ("pool_overflow", "no_healthy_upstream", "timeout"):
        log(service, "warn", {"lib": "envoy-proxy", "msg": phrase, "upstream": upstream, "code": status})
        spn("u1-cli", None, service, "CLIENT", {**code, "server.address": upstream, "upstream_cluster": cluster,
                                                "response_flags": flag})
    elif failed and kind == "rate_limited":
        log(edge, "warn", {"lib": "envoy-proxy", "msg": phrase, "code": status})
        spn("u1-edge", None, edge, "SERVER", {**code, "response_flags": flag,
                                              "http.response.header.x-envoy-ratelimited": "true"})
    elif failed and kind == "retries":
        log(service, "warn", {"lib": "envoy-proxy", "msg": phrase, "attempts": retries + 1, "upstream": upstream})
        spn("u1-cli", None, service, "CLIENT", {**code, "server.address": upstream, "response_flags": flag,
                                                "retry_count": retries})
        spn("u1-srv", "u1-cli", upstream, "SERVER", code)
    elif failed and kind == "pod_crash":
        log(service, "error", {"pod": pod, "msg": phrase, "code": status}, None)
        spn("u1-srv", None, service, "SERVER", {**code, "k8s.pod.name": pod, "response_flags": flag})
    elif failed and kind in ("upstream_error", "canary"):
        sub = {"subset": "canary"} if kind == "canary" else {}
        log(service, "error", {"lib": "envoy-proxy", "msg": phrase, **sub, "upstream": upstream})
        spn("u1-cli", None, service, "CLIENT", {**code, "server.address": upstream, **sub, "response_flags": flag})
        spn("u1-srv", "u1-cli", upstream, "SERVER", {**code, **({"rollout": "canary"} if sub else {})})

    context: dict[str, Any] = {
        "services": [{"id": s, "owner": "not stated", "edge_path": True} for s in dict.fromkeys(
            (service, upstream, edge))],
        "declared_emergency_pattern": "^EMERGENCY-", "decision_time": iso(end)}
    if pod:
        context["pods"] = {service: [pod]}
    if kind == "canary":
        context["active_canary_routes"] = [{"route": f"VirtualService/{service}-to-{upstream}", "subset": "canary",
                                            "weight_percent": round(100 * failed / total, 2)}]
    if summary.get("self_heal") and revisions:
        context["controllers"] = [{"name": "argocd", "app": "operator-stated", "path": revisions[0]["repository"],
                                   "auto_sync": True, "self_heal": True, "revert_within_seconds": 30}]
    return {
        "scenario": "custom", "title": str(summary.get("title") or "").strip() or f"Operator input: {kind}",
        "source": "operator-input", "input": dict(summary),
        "window": {"start": iso(start), "end": iso(end), "requests_per_second": round(total / seconds, 3)},
        "context": context, "request_observations": {"columns": COLUMNS, "rows": rows},
        "metric_series": metrics, "log_lines": logs, "trace_spans": spans, "config_revisions": revisions}


class CustomScenarios:
    """ScenarioSource: a CUSTOM-<n> id is a stored operator document, anything else goes to `default`."""

    def __init__(self, default, directory: Optional[Path], clock: Clock, service: str, edge: str):
        self.default, self.clock, self.service, self.edge = default, clock, service, edge
        self._dir = Path(directory) if directory else None

    def __getattr__(self, name: str):
        return getattr(self.default, name)

    @property
    def directory(self) -> Path:
        if self._dir is None:  # a throwaway platform (":memory:") keeps its inputs in a throwaway folder
            self._dir = Path(tempfile.mkdtemp(prefix="chabagan-custom-"))
        return self._dir

    # ------------------------------------------------------------------ ScenarioSource

    def list(self) -> list[Mapping[str, Any]]:
        return self.default.list()

    def load(self, scenario_id: str) -> ScenarioBundle:
        if not custom_id(scenario_id):
            return self.default.load(scenario_id)
        path = self._path(scenario_id)
        if path is None or not path.exists():
            raise NotFound(f"scenario {scenario_id} was not found",
                           detail="see /scenarios/custom; no other scenario is substituted")
        return self._bundle(json.loads(path.read_text(encoding="utf-8")), scenario_id, path)

    # ------------------------------------------------------------------ operator input

    def custom(self) -> list[dict]:
        if self._dir is None or not self._dir.exists():
            return []
        rows = []
        for path in sorted(self._dir.glob(f"{PREFIX}*.json")):
            doc = json.loads(path.read_text(encoding="utf-8"))
            rows.append({"id": path.stem, "title": doc.get("title", ""), "kind": "custom",
                         "mode": "summary" if doc.get("input") else "document",
                         "created_at": doc.get("created_at"), "created_by": doc.get("created_by"),
                         "counts": _counts(doc)})
        return rows

    def add_summary(self, summary: Mapping[str, Any], actor: Optional[str] = None) -> dict:
        now = self.clock.now().replace(microsecond=0)
        return self._store(build_document(summary, now, self.service, self.edge), actor)

    def add_document(self, document: Mapping[str, Any], title: str = "", actor: Optional[str] = None) -> dict:
        if not isinstance(document, Mapping):
            raise _bad("data must be a JSON object",
                       "send the compact scenario document; see /scenarios/custom/template")
        doc = dict(document)
        doc["title"] = str(title or doc.get("title") or "Operator document").strip()
        doc.setdefault("source", "operator-document")
        rows = (doc.get("request_observations") or {}).get("rows")
        if not isinstance(rows, list) or not rows:
            raise _bad("request_observations.rows is required and cannot be empty",
                       "the indicator is computed from the request observations")
        if len(rows) > MAX_REQUESTS:
            raise _bad(f"at most {MAX_REQUESTS} request observations", f"got {len(rows)}")
        return self._store(doc, actor)

    # ------------------------------------------------------------------ internals

    def _path(self, scenario_id: str) -> Optional[Path]:
        if not re.fullmatch(rf"{PREFIX}\d{{3,6}}", scenario_id):  # never a path taken from the request
            return None
        return self.directory / f"{scenario_id}.json"

    def _bundle(self, doc: Mapping[str, Any], scenario_id: str, path: Path) -> ScenarioBundle:
        try:
            sc = parse_scenario(doc, scenario_id, str(doc.get("title") or scenario_id), path, "operator-input")
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            what = f"missing key {exc}" if isinstance(exc, KeyError) else str(exc)
            raise _bad(f"the document is not a valid scenario: {what}",
                       "it must have the compact fixture shape; see /scenarios/custom/template") from exc
        return ScenarioBundle(sc.id, sc.title, sc.telemetry, sc.evidence, sc.scenario_context, sc.reading)

    def _store(self, doc: dict, actor: Optional[str]) -> dict:
        doc["created_at"] = self.clock.now().isoformat()
        doc["created_by"] = actor or "operator"
        self._bundle(doc, f"{PREFIX}000", Path("unsaved"))  # refuse a document the platform cannot read
        directory = self.directory
        directory.mkdir(parents=True, exist_ok=True)
        text = json.dumps(doc, separators=(",", ":"))
        n = max([int(p.stem[len(PREFIX):]) for p in directory.glob(f"{PREFIX}*.json")
                 if p.stem[len(PREFIX):].isdigit()] or [0])
        while True:  # exclusive create: two API instances never hand out the same id
            n += 1
            path = directory / f"{PREFIX}{n:03d}.json"
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            except FileExistsError:
                continue
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            return {"id": path.stem, "title": doc["title"], "kind": "custom", "counts": _counts(doc),
                    "window": doc["window"], "created_at": doc["created_at"], "created_by": doc["created_by"]}


def _counts(doc: Mapping[str, Any]) -> dict:
    return {"request_observations": len((doc.get("request_observations") or {}).get("rows") or []),
            "metric_series": len(doc.get("metric_series") or []), "log_lines": len(doc.get("log_lines") or []),
            "trace_spans": len(doc.get("trace_spans") or []),
            "config_revisions": len(doc.get("config_revisions") or [])}


def template() -> dict:
    """A small, complete document an operator can edit and send back as `data`."""
    doc = build_document({"title": "My incident", "total_requests": 20, "failed_requests": 4,
                          "failure": "pool_overflow", "upstream": "ledger-service", "window_minutes": 1,
                          "change": {"object_kind": "DestinationRule", "object_name": "ledger-service",
                                     "field": "trafficPolicy.connectionPool.tcp.maxConnections",
                                     "previous_value": "200", "current_value": "20", "author": "you@example.com",
                                     "minutes_ago": 10, "message": "lower the pool cap", "commit_sha": "abc1234"}},
                         datetime.fromisoformat("2026-12-05T10:00:00+06:00"), "payments-api", "gateway-edge")
    doc.pop("input")
    doc["source"] = "operator-document"
    return doc
