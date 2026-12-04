"""OTLP JSON -> core records (Anti-Corruption Layer shared by the fixture and the live Tempo/Loki adapters).

* span kind numbers (or SPAN_KIND_* names) become names;
* the legacy Envoy attribute http.status_code and the stable http.response.status_code become one
  status_code (statement Section 17 item 8; the Collector's transform processor does the same);
* the legacy log label Service_Name becomes the service;
* ids are hex (Tempo returns base64).
"""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any

from chabagan.core.telemetry import LogRec, SpanRec

SPAN_KINDS = {0: "UNSPECIFIED", 1: "INTERNAL", 2: "SERVER", 3: "CLIENT", 4: "PRODUCER", 5: "CONSUMER"}
STATUS_KEYS = ("http.response.status_code", "http.status_code")  # stable first, then legacy (Envoy)
SERVICE_KEYS = ("service.name", "Service_Name", "service_name")


def nano(text: Any) -> datetime:
    return datetime.fromtimestamp(int(text) / 1e9, tz=timezone.utc)


def attr_value(v: dict) -> Any:
    for key in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if key in v:
            return int(v[key]) if key == "intValue" else v[key]
    return json.dumps(v)


def attrs(items: list) -> dict:
    return {a["key"]: attr_value(a.get("value", {})) for a in items or []}


def _kind(k: Any) -> str:
    if isinstance(k, str) and not k.isdigit():
        return k.replace("SPAN_KIND_", "") or "UNSPECIFIED"
    return SPAN_KINDS.get(int(k or 0), "UNSPECIFIED")


def _hex(v: str) -> str:
    if not v or all(c in "0123456789abcdefABCDEF" for c in v):
        return (v or "").lower()
    return base64.b64decode(v).hex()


def parse_spans(resource_spans: list) -> list[SpanRec]:
    out: list[SpanRec] = []
    for rs in resource_spans or []:
        res = attrs(rs.get("resource", {}).get("attributes"))
        service = str(next((res[k] for k in SERVICE_KEYS if k in res), ""))
        for ss in rs.get("scopeSpans", rs.get("instrumentationLibrarySpans", [])):
            for s in ss.get("spans", []):
                a = attrs(s.get("attributes"))
                code = next((a[k] for k in STATUS_KEYS if k in a), None)
                for k in STATUS_KEYS:
                    a.pop(k, None)
                start, end = nano(s["startTimeUnixNano"]), nano(s["endTimeUnixNano"])
                status = s.get("status", {}).get("code", 0)
                out.append(SpanRec(_hex(s["traceId"]), _hex(s["spanId"]), _hex(s.get("parentSpanId", "") or ""),
                                   service, _kind(s.get("kind", 0)), s.get("name", ""), start,
                                   (end - start).total_seconds() * 1000, status in (2, "STATUS_CODE_ERROR"),
                                   int(code) if code is not None else None, {k: str(v) for k, v in a.items()}))
    out.sort(key=lambda r: (r.start, r.trace_id, r.span_id))
    return out


def parse_logs(resource_logs: list) -> list[LogRec]:
    out: list[LogRec] = []
    n = 0
    for rl in resource_logs or []:
        res = attrs(rl.get("resource", {}).get("attributes"))
        for sl in rl.get("scopeLogs", []):
            for rec in sl.get("logRecords", []):
                n += 1
                a = attrs(rec.get("attributes"))
                service = next((str(a.pop(k)) for k in SERVICE_KEYS if k in a), "") or str(
                    next((res[k] for k in SERVICE_KEYS if k in res), ""))
                out.append(LogRec(f"LOG-{n:03d}", nano(rec["timeUnixNano"]), service, rec.get("severityText", ""),
                                  str(attr_value(rec.get("body", {}))), _hex(rec.get("traceId", "") or ""),
                                  {k: str(v) for k, v in a.items()}))
    out.sort(key=lambda r: (r.time, r.id))
    return out


def logql(service: str = "", contains: str = "", trace_id: str = "") -> str:
    q = '{service_name=~"' + (service or ".+") + '"}'
    if contains:
        q += f' |= "{contains}"'
    if trace_id:
        q += f' | trace_id="{trace_id}"'
    return q


def traceql(service: str = "", error_only: bool = False) -> str:
    cond = [f'resource.service.name="{service}"'] if service else []
    if error_only:
        cond.append("status=error")
    return "{" + " && ".join(cond) + "}" if cond else "{}"
