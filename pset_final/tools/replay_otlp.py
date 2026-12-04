#!/usr/bin/env python3
"""Send an advanced scenario's OTLP traces and logs to a Collector (Part II, R7).

    python tools/replay_otlp.py I                       # to http://localhost:4318
    python tools/replay_otlp.py M --endpoint http://collector:4318
    python tools/replay_otlp.py I --shift-to-now        # move timestamps so data lands "now"
    python tools/replay_otlp.py I --split               # R7 fault: spans of one trace go to two
                                                        # Collector replicas (see stack/faults/)
    python tools/replay_otlp.py --variant http2         # a Part II variant file

Uses only the standard library (OTLP/HTTP with JSON encoding).
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.request
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "advanced"


def shift(obj, delta_ns: int):
    if isinstance(obj, dict):
        return {k: (str(int(v) + delta_ns) if k.endswith("UnixNano") and isinstance(v, str) else shift(v, delta_ns)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [shift(x, delta_ns) for x in obj]
    return obj


def post(url: str, body: dict) -> int:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status


def split_traces(traces: dict) -> tuple[dict, dict]:
    """Alternate spans between two payloads, as a load balancer without trace-ID routing would."""
    a, b = {"resourceSpans": []}, {"resourceSpans": []}
    n = 0
    for rs in traces["resourceSpans"]:
        ra = {"resource": rs["resource"], "scopeSpans": []}
        rb = {"resource": rs["resource"], "scopeSpans": []}
        for ss in rs["scopeSpans"]:
            sa, sb = [], []
            for sp in ss["spans"]:
                (sa if n % 2 == 0 else sb).append(sp)
                n += 1
            ra["scopeSpans"].append({"scope": ss["scope"], "spans": sa})
            rb["scopeSpans"].append({"scope": ss["scope"], "spans": sb})
        a["resourceSpans"].append(ra)
        b["resourceSpans"].append(rb)
    return a, b


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", nargs="?", help="I..Q")
    ap.add_argument("--variant", help="name of a file in fixtures/advanced/variants/ (without .json)")
    ap.add_argument("--split", action="store_true", help="send alternate spans to --endpoint and --endpoint-b")
    ap.add_argument("--endpoint-b", default="http://localhost:14318")
    ap.add_argument("--endpoint", default="http://localhost:4318")
    ap.add_argument("--shift-to-now", action="store_true")
    a = ap.parse_args()
    if not (a.scenario or a.variant):
        ap.error("give a scenario (I..Q) or --variant NAME")
    path = FIXTURES / "variants" / f"{a.variant}.json" if a.variant else FIXTURES / f"scenario-{a.scenario}.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    traces, logs = doc["otlp"]["traces"], doc["otlp"]["logs"]
    if a.shift_to_now:
        from datetime import datetime
        end_ns = int(datetime.fromisoformat(doc["window"]["end"]).timestamp() * 1e9)
        delta = time.time_ns() - end_ns
        traces, logs = shift(traces, delta), shift(logs, delta)
    if traces.get("resourceSpans") and a.split:
        ta, tb = split_traces(traces)
        print("traces A:", post(a.endpoint + "/v1/traces", ta), "traces B:", post(a.endpoint_b + "/v1/traces", tb))
    elif traces.get("resourceSpans"):
        print("traces:", post(a.endpoint + "/v1/traces", traces))
    if logs.get("resourceLogs"):
        print("logs:", post(a.endpoint + "/v1/logs", logs))


if __name__ == "__main__":
    main()
