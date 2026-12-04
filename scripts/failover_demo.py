#!/usr/bin/env python3
"""14C on the live stack: independent telemetry paths with automatic failover, read-only mode when
every path is gone, and the platform's own load on the monitored backends during a full analysis.

    python scripts/live_load.py I        # primary Prometheus :9091, replica :9092, Loki, Tempo
    python scripts/failover_demo.py I

Steps (each a full analysis of the scenario; containers are stopped with the docker CLI):
  1. both Prometheus paths up                 -> served by the primary
  2. primary stopped                          -> served by the replica, same verdict
  3. primary and replica stopped              -> served by the platform's telemetry archive
  4. both stopped, no archive configured      -> analysis stops at collect, read-only
Both containers are started again at the end. Results go to data/live/failover-<scenario>.json.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from chabagan.adapters.clock import SystemClock  # noqa: E402
from chabagan.adapters.config_yaml import load_slis  # noqa: E402
from chabagan.adapters.live import backends  # noqa: E402
from chabagan.adapters.telemetry_source import TelemetrySource, load_telemetry_config  # noqa: E402
from chabagan.core.pipeline import AnalysisSettings, run  # noqa: E402

BACKENDS = {"prometheus": "http://127.0.0.1:9091", "prometheus_replica": "http://127.0.0.1:9092",
            "loki": "http://127.0.0.1:3100", "tempo": "http://127.0.0.1:3200"}


def docker(action: str, *names: str) -> None:
    subprocess.run(["docker", action, *names], check=True, capture_output=True)


def analyse(scenario: str, metrics: list[str]) -> dict:
    cfg = load_telemetry_config()
    cfg["ports"] = {"metrics": metrics, "logs": "loki", "traces": "tempo", "changes": "fixture"}
    cfg["backends"] = dict(BACKENDS)
    cfg["timeout_seconds"] = 2
    src = TelemetrySource(SystemClock(), None, cfg)
    slis, ladder = load_slis()
    backends.REQUESTS.clear()
    t0 = time.perf_counter()
    r = run(src.load(scenario), slis, ladder, AnalysisSettings())
    seconds = time.perf_counter() - t0
    a = r.get("attribute") or {}
    return {
        "metrics_paths": metrics,
        "ended": r["ended"],
        "verdict": {"status": a.get("status"), "primary": (a.get("primary") or {}).get("id"),
                    "mechanisms": [m["id"] for m in a.get("mechanisms", [])],
                    "paging": (r.get("observe") or {}).get("paging")},
        "paths": r.get("paths", {}),
        "degraded": r["degraded"],
        "load": {"seconds": round(seconds, 2), "queries_budgeted": r["query_budget"]["queries"],
                 "query_bound": r["query_budget"]["max_queries"],
                 "http_requests": {k.split("//")[1]: v for k, v in backends.REQUESTS.items()},
                 "requests_per_second": {k.split("//")[1]: round(v / seconds, 1)
                                         for k, v in backends.REQUESTS.items()}},
    }


def show(title: str, res: dict) -> None:
    m = res["paths"].get("metrics", {})
    print(f"\n== {title}")
    print(f"   verdict: {res['verdict']}" if not res["ended"] else f"   ENDED at {res['ended']['stage']}: "
          f"{res['ended']['reason'][:160]}")
    print(f"   metrics served by {m.get('used')} (served {m.get('served')}); switches: "
          + "; ".join(f"{e['from']} -> {e['to'] or 'none'} after {e['calls']} call(s)" for e in m.get("events", []))
          if m else "")
    ld = res["load"]
    print(f"   load: {ld['http_requests']} in {ld['seconds']}s -> {ld['requests_per_second']} req/s "
          f"(budget {ld['queries_budgeted']}/{ld['query_bound']} queries)")


def main() -> int:
    scenario = sys.argv[1] if len(sys.argv) > 1 else "I"
    primary, replica = f"chabagan-prom-{scenario.lower()}", f"chabagan-prom-{scenario.lower()}-replica"
    three = ["prometheus", "prometheus_replica", "fixture"]
    steps = []
    try:
        steps.append(("both paths up", analyse(scenario, three)))
        docker("stop", primary)
        steps.append(("primary stopped", analyse(scenario, three)))
        docker("stop", replica)
        steps.append(("primary and replica stopped", analyse(scenario, three)))
        steps.append(("both stopped, no archive", analyse(scenario, ["prometheus", "prometheus_replica"])))
    finally:
        docker("start", primary, replica)
    for title, res in steps:
        show(title, res)
    base = steps[0][1]["verdict"]
    same = [t for t, r in steps[1:3] if r["verdict"] == base]
    ok = (len(same) == 2 and steps[0][1]["paths"]["metrics"]["used"] == ["prometheus"]
          and steps[1][1]["paths"]["metrics"]["used"] == ["prometheus_replica"]
          and steps[2][1]["paths"]["metrics"]["used"] == ["fixture"] and steps[3][1]["ended"] is not None)
    out = ROOT / "data" / "live" / f"failover-{scenario}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"scenario": scenario, "at": datetime.now(timezone.utc).isoformat(), "passed": ok,
                               "steps": [{"step": t, **r} for t, r in steps]}, indent=2, default=str),
                   encoding="utf-8")
    print(f"\n{'PASS' if ok else 'FAIL'}: failover and read-only behaviour; raw results in {out.relative_to(ROOT)}")
    return 0 if ok else 1


if __name__ == "__main__":
    tempfile.tempdir = None
    sys.exit(main())
