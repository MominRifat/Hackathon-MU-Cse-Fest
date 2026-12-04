"""Fixture adapters for the four query ports over fixtures/advanced (Part II, scenarios I-Q and variants).

This is the Anti-Corruption Layer for Part II telemetry:
  * OTLP JSON -> SpanRec / LogRec; span kind numbers become names; the legacy Envoy attribute
    http.status_code and the stable http.response.status_code become one status_code; the
    legacy log label Service_Name becomes the service.
  * change events from git, GitOps, Kubernetes audit and feature flags become one ChangeRec
    shape; two rows of one commit (one per field) become one change with two fields.
  * every result carries the query a live backend would run (PromQL, LogQL, TraceQL), and a
    link to it on the local stack, so evidence opens the real query when the stack is up.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

from chabagan.adapters.fixture.loader import DEFAULT_FIXTURES
from chabagan.adapters.otlp import logql, parse_logs, parse_spans, traceql
from chabagan.core.errors import NotFound
from chabagan.core.telemetry import ChangeRec, Grid, MeshContext, QueryResult, Selector, Series, TelemetryPorts

KINDS = {"destinationrules": "DestinationRule", "destinationrule": "DestinationRule",
         "virtualservices": "VirtualService", "virtualservice": "VirtualService",
         "deployments": "Deployment", "deployment": "Deployment", "configmap": "ConfigMap",
         "configmaps": "ConfigMap", "kustomization": "Kustomization", "application": "Application"}

PROMETHEUS = "http://localhost:9090"
LOKI = "http://localhost:3100"
TEMPO = "http://localhost:3200"


def _ts(text: str) -> datetime:
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise ValueError(f"timestamp {text!r} has no UTC offset")
    return value


def object_of(path_or_resource: str) -> str:
    """destinationrules/ledger-service.yaml -> DestinationRule/ledger-service; configmap/x -> ConfigMap/x."""
    parts = path_or_resource.strip("/").split("/")
    if len(parts) >= 2:
        kind = KINDS.get(parts[-2].lower())
        if kind:
            return f"{kind}/{re.sub(r'\.ya?ml$', '', parts[-1])}"
    return path_or_resource


# ---------------------------------------------------------------- document cache


@lru_cache(maxsize=32)
def _read(path: str, mtime: float) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _doc(path: Path) -> dict:
    return _read(str(path), path.stat().st_mtime)


# ---------------------------------------------------------------- port adapters


class FixtureMetrics:
    backend = "prometheus"

    def __init__(self, doc: dict, base_url: str = PROMETHEUS):
        w = doc["window"]
        self._grid = Grid(_ts(w["start"]), int(w["step_seconds"]), int(w["points"]))
        self._series = [Series(c["name"], dict(c["labels"]), tuple(c["values"]), c.get("type", "counter"),
                               tuple(c.get("exemplars") or ())) for c in doc.get("counters", [])]
        self.base_url = base_url

    def grid(self) -> Grid:
        return self._grid

    def names(self) -> tuple[str, ...]:
        return tuple(sorted({s.name for s in self._series}))

    def select(self, selector: Selector) -> QueryResult:
        hits = tuple(s for s in self._series if selector.matches(s.name, s.labels))
        q = selector.text()
        link = f"{self.base_url}/graph?g0.expr={quote(q)}&g0.range_input=72h"
        return QueryResult(self.backend, q, hits, link)


class FixtureLogs:
    backend = "loki"

    def __init__(self, doc: dict, base_url: str = LOKI):
        self.base_url = base_url
        self._logs = parse_logs(doc.get("otlp", {}).get("logs", {}).get("resourceLogs", []))

    def search(self, start: datetime, end: datetime, service: str = "", contains: str = "",
               trace_id: str = "") -> QueryResult:
        hits = tuple(r for r in self._logs if start <= r.time <= end and (not service or r.service == service)
                     and (not contains or contains.lower() in r.body.lower())
                     and (not trace_id or r.trace_id == trace_id))
        q = logql(service, contains, trace_id)
        return QueryResult(self.backend, q, hits, f"{self.base_url}/loki/api/v1/query_range?query={quote(q)}")


class FixtureTraces:
    backend = "tempo"

    def __init__(self, doc: dict, base_url: str = TEMPO):
        self.base_url = base_url
        self._spans = parse_spans(doc.get("otlp", {}).get("traces", {}).get("resourceSpans", []))

    def search(self, start: datetime, end: datetime, service: str = "", error_only: bool = False) -> QueryResult:
        hits = tuple(s for s in self._spans if start <= s.start <= end and (not service or s.service == service)
                     and (not error_only or s.error))
        q = traceql(service, error_only)
        return QueryResult(self.backend, q, hits, f"{self.base_url}/api/search?q={quote(q)}")

    def trace(self, trace_id: str) -> QueryResult:
        hits = tuple(s for s in self._spans if s.trace_id == trace_id)
        return QueryResult(self.backend, f"trace:{trace_id}", hits, f"{self.base_url}/api/traces/{trace_id}")


class FixtureChanges:
    backend = "changes"
    QUERIES = {"git": "git log --since={start} --until={end} --all -p",
               "gitops": "argocd app history / flux events --since={start}",
               "k8s_audit": "audit log: verb!~get|list|watch, {start}..{end}",
               "feature_flag": "flagd change log {start}..{end}"}

    def __init__(self, doc: dict):
        self._by_source: dict[str, list[ChangeRec]] = {s: [] for s in self.QUERIES}
        git: dict[str, dict] = {}
        counters: dict[str, int] = {}
        for e in doc.get("change_events", []):
            src = e.get("source", "unknown")
            at = _ts(e["at"])
            if src == "git":
                sha = e.get("sha") or "unknown"
                key = f"{sha}@{e['at']}" if sha == "unknown" else sha
                g = git.setdefault(key, {"e": e, "fields": []})
                if e.get("field") or e.get("previous") is not None:
                    g["fields"].append((e.get("field") or "", e.get("previous"), e.get("current")))
                continue
            counters[src] = counters.get(src, 0) + 1
            rec = self._other(src, at, e, counters[src])
            self._by_source.setdefault(src, []).append(rec)
        for key, g in git.items():
            e = g["e"]
            path = e.get("path") or ""
            self._by_source["git"].append(ChangeRec(
                id=e.get("sha") or key, source="git", at=_ts(e["at"]), object=object_of(path) if path else "",
                fields=tuple(g["fields"]), author=e.get("author") or "unknown",
                merged_by=e.get("merged_by") or "", message=e.get("message") or "", verb="commit",
                revision=e.get("sha") or "", signed=e.get("signed"), change_record=e.get("change_record") or "",
                emergency=bool(e.get("is_emergency")),
                extra={k: v for k, v in e.items() if k in ("repo", "path", "squash")}))
        for recs in self._by_source.values():
            recs.sort(key=lambda r: (r.at, r.id))

    @staticmethod
    def _other(src: str, at: datetime, e: dict, n: int) -> ChangeRec:
        if src == "gitops":
            name = e.get("app") or e.get("name") or ""
            kind = "Kustomization" if e.get("controller") == "flux" else "Application"
            fields = (("image", None, e["image"]),) if e.get("image") else ()
            return ChangeRec(f"gitops-{n}", src, at, f"{kind}/{name}", fields,
                             e.get("initiated_by") or e.get("controller") or "", "", e.get("reason") or "",
                             verb=e.get("event", ""), revision=e.get("revision") or "",
                             extra={k: e[k] for k in ("controller", "result", "image", "reason") if k in e})
        if src == "k8s_audit":
            fields = ((e["field"], e.get("previous"), e.get("value")),) if e.get("field") else ()
            return ChangeRec(f"audit-{n}", src, at, object_of(e.get("resource", "")), fields, e.get("user", ""), "",
                             e.get("note") or "", verb=e.get("verb", ""),
                             extra={k: e[k] for k in ("user_agent", "note", "resource") if k in e})
        if src == "feature_flag":
            return ChangeRec(f"flag-{n}", src, at, f"Flag/{e.get('flag', '')}",
                             (("state", e.get("previous"), e.get("current")),), e.get("actor", ""), "", "",
                             verb="set", extra={"provider": e.get("provider", "")})
        return ChangeRec(f"{src}-{n}", src, at, "", (), "", "", json.dumps(e), extra=dict(e))

    def sources(self) -> tuple[str, ...]:
        return tuple(self._by_source)

    def list(self, source: str, start: datetime, end: datetime) -> QueryResult:
        recs = tuple(r for r in self._by_source.get(source, []) if start <= r.at <= end)
        q = self.QUERIES.get(source, source).format(start=start.isoformat(), end=end.isoformat())
        return QueryResult(source, q, recs)


# ---------------------------------------------------------------- source of incidents


class AdvancedFixtureSource:
    """Lists and opens the advanced scenarios and variants. A regenerated set (--seed) loads the same way."""

    def __init__(self, base: Optional[Path] = None):
        self.dir = (base or DEFAULT_FIXTURES) / "advanced"

    def _index(self) -> dict:
        path = self.dir / "index.json"
        if not path.exists():
            raise NotFound("no advanced fixtures", detail=f"{path} is missing; run tools/make_fixtures.py")
        return _doc(path)

    def list(self) -> list[dict]:
        idx = self._index()
        rows = [{"id": s["id"], "title": s["title"], "kind": "scenario"} for s in idx.get("scenarios", [])]
        rows += [{"id": v["id"], "title": v["title"], "kind": "variant", "requirement": v.get("requirement")}
                 for v in idx.get("variants", [])]
        return rows

    def load(self, scenario_id: str) -> TelemetryPorts:
        rows = {r["id"]: r for r in self._index().get("scenarios", []) + self._index().get("variants", [])}
        if scenario_id not in rows:
            raise NotFound(f"advanced scenario {scenario_id} was not found",
                           detail="see /advanced/scenarios; no other scenario is substituted")
        doc = _doc(self.dir / rows[scenario_id]["file"])
        ctx = doc.get("context", {})
        metrics = FixtureMetrics(doc)
        return TelemetryPorts(
            id=scenario_id, title=doc.get("title", scenario_id), metrics=metrics, logs=FixtureLogs(doc),
            traces=FixtureTraces(doc), changes=FixtureChanges(doc),
            context=MeshContext(
                mesh_mode=ctx.get("mesh_mode", "sidecar"), protocol=ctx.get("protocol", "HTTP/1.1"),
                controllers=tuple(ctx.get("controllers", [])),
                stats_inclusions=tuple((ctx.get("proxy_stats_matcher") or {}).get("inclusionRegexps", [])),
                waypoints=tuple(ctx.get("waypoints", [])), sync_windows=tuple(ctx.get("sync_windows", []))),
            decision_time=metrics.grid().end)
