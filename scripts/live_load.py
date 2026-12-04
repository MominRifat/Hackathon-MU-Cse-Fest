#!/usr/bin/env python3
"""Load one advanced scenario into the free local stack so the live adapters can analyse it (R7).

    docker compose -f pset_final/stack/docker-compose.yml up -d
    python scripts/live_load.py I
    CHABAGAN_METRICS_ADAPTER=prometheus CHABAGAN_LOGS_ADAPTER=loki CHABAGAN_TRACES_ADAPTER=tempo \
        CHABAGAN_PROMETHEUS_URL=http://localhost:9091 python -m chabagan.cli advanced I

Loki and Tempo search only their ingesters for recent time ranges, so data with the fixture's old
timestamps is accepted but never found. The scenario is therefore loaded moved forward by a whole
number of grid steps (window end -> just before now):

  1. traces and logs, shifted, as OTLP/HTTP JSON to the Collector (the same path production data takes);
  2. the 72 h counters, shifted, as OpenMetrics -> promtool blocks -> a Prometheus on :9091 and an
     independent replica on :9092 (14C failover; the stack's own Prometheus keeps scraping the Collector);
  3. the offset to data/live/shift.json, which the live adapters read (an Anti-Corruption Layer:
     they query at scenario time + shift and hand the core scenario time again).

Standard library only, plus the docker CLI for promtool and the extra Prometheus.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "pset_final" / "fixtures" / "advanced"
LIVE = ROOT / "data" / "live"
PROM_IMAGE = "prom/prometheus:v2.54.1"
PROM_CONFIG = """global:
  scrape_interval: 1m
scrape_configs: []
"""


def shift_otlp(obj, delta_ns: int):
    if isinstance(obj, dict):
        return {k: (str(int(v) + delta_ns) if k.endswith("UnixNano") and isinstance(v, str)
                    else shift_otlp(v, delta_ns)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [shift_otlp(x, delta_ns) for x in obj]
    return obj


def post(url: str, body: dict) -> int:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310 - local Collector
        return r.status


def esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"')


def openmetrics(doc: dict, delta_s: int) -> str:
    """The scenario's counters as OpenMetrics, shifted; scrape-gap points (null) stay missing."""
    start = int(datetime.fromisoformat(doc["window"]["start"]).timestamp()) + delta_s
    step = int(doc["window"]["step_seconds"])
    out, typed = [], set()
    for s in sorted(doc["counters"], key=lambda c: c["name"]):
        name = s["name"]
        if name not in typed:
            if name.endswith("_total"):
                out.append(f"# TYPE {name[:-6]} counter")
            elif s.get("type") == "gauge":
                out.append(f"# TYPE {name} gauge")
            typed.add(name)
        labels = ",".join(f'{k}="{esc(str(v))}"' for k, v in sorted(s["labels"].items()))
        out += [f"{name}{{{labels}}} {v} {start + i * step}" for i, v in enumerate(s["values"]) if v is not None]
    out.append("# EOF")
    return "\n".join(out) + "\n"


def docker(*args: str) -> None:
    subprocess.run(["docker", *args], check=True)


def wait_ready(url: str, seconds: int = 60) -> None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3):  # noqa: S310 - local
                return
        except OSError:
            time.sleep(1)
    raise SystemExit(f"{url} not ready after {seconds}s")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("scenario", help="I..Q, or a variant name in fixtures/advanced/variants/")
    ap.add_argument("--collector", default="http://localhost:4318")
    ap.add_argument("--prom-port", type=int, default=9091)
    ap.add_argument("--replica-port", type=int, default=9092)
    ap.add_argument("--fresh", action="store_true", help="new shift even if the last load is recent")
    ap.add_argument("--skip-metrics", action="store_true", help="traces and logs only")
    a = ap.parse_args()
    path = FIXTURES / f"scenario-{a.scenario}.json"
    if not path.exists():
        path = FIXTURES / "variants" / f"{a.scenario}.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    step = int(doc["window"]["step_seconds"])
    end = datetime.fromisoformat(doc["window"]["end"]).timestamp()
    shifts_file = LIVE / "shift.json"
    shifts = json.loads(shifts_file.read_text(encoding="utf-8")) if shifts_file.exists() else {}
    previous = shifts.get(a.scenario)
    if previous is not None and time.time() - (end + previous) < 3600 and not a.fresh:
        delta_s = int(previous)  # a reload lands on the same timestamps: Loki and Tempo deduplicate
    else:
        delta_s = int((time.time() - 120 - end) // step) * step  # whole grid steps; window ends ~2 min ago
    print(f"scenario {a.scenario}: shift {delta_s}s ({delta_s / 86400:.1f} days)")

    traces, logs = doc["otlp"]["traces"], doc["otlp"]["logs"]
    if traces.get("resourceSpans"):
        print("traces ->", post(a.collector + "/v1/traces", shift_otlp(traces, delta_s * 10**9)))
    if logs.get("resourceLogs"):
        print("logs   ->", post(a.collector + "/v1/logs", shift_otlp(logs, delta_s * 10**9)))

    if not a.skip_metrics:
        work = LIVE / f"prom-{a.scenario}"
        names = [f"chabagan-prom-{a.scenario.lower()}", f"chabagan-prom-{a.scenario.lower()}-replica"]
        for n in names:
            subprocess.run(["docker", "rm", "-f", n], capture_output=True)
        if work.exists():
            docker("run", "--rm", "--user", "root", "-v", f"{work}:/w", "--entrypoint", "sh", PROM_IMAGE,
                   "-c", "rm -rf /w/tsdb /w/tsdb-replica /w/counters.om")
        work.mkdir(parents=True, exist_ok=True)
        # no scrape jobs: this TSDB holds only the scenario (not Prometheus' own metrics)
        (work / "prometheus.yml").write_text(PROM_CONFIG, encoding="utf-8", newline=chr(10))
        (work / "counters.om").write_text(openmetrics(doc, delta_s), encoding="utf-8", newline=chr(10))
        docker("run", "--rm", "--user", "root", "-v", f"{work}:/w", "--entrypoint", "sh", PROM_IMAGE, "-c",
               "promtool tsdb create-blocks-from openmetrics /w/counters.om /w/tsdb && cp -r /w/tsdb /w/tsdb-replica")
        # two independent paths (14C): a primary and a replica, each with its own copy of the blocks
        for n, tsdb, port in ((names[0], "tsdb", a.prom_port), (names[1], "tsdb-replica", a.replica_port)):
            docker("run", "-d", "--name", n, "--user", "root", "-p", f"{port}:9090",
                   "-v", f"{work / tsdb}:/prometheus",
                   "-v", f"{work / 'prometheus.yml'}:/etc/chabagan/prometheus.yml:ro",
                   PROM_IMAGE, "--config.file=/etc/chabagan/prometheus.yml", "--storage.tsdb.path=/prometheus",
                   "--storage.tsdb.retention.time=30d")
        for n, port in zip(names, (a.prom_port, a.replica_port), strict=True):
            wait_ready(f"http://localhost:{port}/-/ready")
            print(f"prometheus -> http://localhost:{port} ({n}; docker rm -f {n} to stop)")

    LIVE.mkdir(parents=True, exist_ok=True)
    shifts[a.scenario] = delta_s
    shifts_file.write_text(json.dumps(shifts, indent=2) + "\n", encoding="utf-8")
    print(f"shift -> {shifts_file.relative_to(ROOT)}")


if __name__ == "__main__":
    sys.exit(main())
