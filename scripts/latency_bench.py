#!/usr/bin/env python3
"""Latency of the platform's own API, with the method stated (statement 14B).

    python scripts/latency_bench.py --base http://127.0.0.1:8001 --concurrency 8 --duration 30

Method (also written into the result file, so a number is never separated from how it was taken):
  - closed loop: `concurrency` client threads, each with one persistent HTTP/1.1 connection, each sending
    the next request as soon as the previous answer has been read in full. No think time.
  - one route at a time, for `duration` seconds after `warmup` seconds that are not counted.
  - a latency is the client-side wall time (time.perf_counter) from sending the request to reading the
    last byte of the body, on the same host as the server (loopback: no network latency is included).
  - percentiles are nearest-rank over every counted request (no sampling, no histogram buckets).
  - a non-2xx answer or a transport error is counted as an error and its latency is still included.

A closed loop measures the service at the load these clients can generate; it does not show the latency
at a fixed arrival rate (coordinated omission applies), and it says nothing about a different machine.
"""
from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import platform
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ROUTES = ["/incidents", "/scenarios", "/slo", "/health"]


def percentile(sorted_ms: list[float], q: float) -> float:
    """Nearest-rank: the smallest value with at least q of the observations at or below it."""
    return sorted_ms[max(0, math.ceil(q * len(sorted_ms)) - 1)]


def run_route(base: str, route: str, concurrency: int, duration: float, warmup: float) -> dict:
    u = urllib.parse.urlparse(base)
    samples: list[list[float]] = [[] for _ in range(concurrency)]
    errors = [0] * concurrency
    start = time.perf_counter() + 0.2
    count_from, stop_at = start + warmup, start + warmup + duration

    def client(i: int) -> None:
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=30)
        while time.perf_counter() < start:
            time.sleep(0.005)
        while True:
            t0 = time.perf_counter()
            if t0 >= stop_at:
                break
            ok = False
            try:
                conn.request("GET", route, headers={"Accept": "application/json"})
                resp = conn.getresponse()
                resp.read()
                ok = 200 <= resp.status < 300
            except (OSError, http.client.HTTPException):
                conn.close()
                conn = http.client.HTTPConnection(u.hostname, u.port, timeout=30)
            t1 = time.perf_counter()
            if t0 >= count_from:
                samples[i].append((t1 - t0) * 1000)
                errors[i] += not ok
        conn.close()

    threads = [threading.Thread(target=client, args=(i,), daemon=True) for i in range(concurrency)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ms = sorted(x for s in samples for x in s)
    if not ms:
        return {"route": f"GET {route}", "requests": 0, "errors": sum(errors)}
    return {"route": f"GET {route}", "requests": len(ms), "errors": sum(errors),
            "throughput_rps": round(len(ms) / duration, 1), "mean_ms": round(sum(ms) / len(ms), 2),
            "p50_ms": round(percentile(ms, 0.50), 2), "p95_ms": round(percentile(ms, 0.95), 2),
            "p99_ms": round(percentile(ms, 0.99), 2), "max_ms": round(ms[-1], 2)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="http://127.0.0.1:8001", help="one instance, not the load balancer")
    ap.add_argument("--routes", nargs="*", default=DEFAULT_ROUTES)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--duration", type=float, default=30.0)
    ap.add_argument("--warmup", type=float, default=3.0)
    ap.add_argument("--out", default=str(ROOT / "data" / "bench"))
    a = ap.parse_args()

    u = urllib.parse.urlparse(a.base)
    try:
        c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
        c.request("GET", "/health")
        health = json.loads(c.getresponse().read())
        c.request("GET", "/incidents")
        incidents = len(json.loads(c.getresponse().read()))
        c.close()
    except OSError as exc:
        print(f"no instance at {a.base}: {exc}")
        return 2

    result = {
        "measured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": a.base, "instance": health.get("instance"), "version": health.get("version"),
        "method": {"load_model": "closed loop, no think time", "concurrency": a.concurrency,
                   "connections": "one persistent HTTP/1.1 connection per client thread",
                   "duration_seconds": a.duration, "warmup_seconds_not_counted": a.warmup,
                   "latency": "client-side wall time, request sent to last body byte read, loopback",
                   "percentile": "nearest-rank over every counted request",
                   "client": f"Python {platform.python_version()} http.client, same host as the server"},
        "environment": {"os": platform.platform(), "cpu": platform.processor(), "logical_cpus": os.cpu_count(),
                        "server": "one uvicorn process (one event loop; sync handlers in the thread pool), "
                                  "SQLite WAL store", "incidents_in_store": incidents},
        "routes": []}
    print(f"target {a.base} ({health.get('instance')} {health.get('version')}), concurrency {a.concurrency}, "
          f"{a.duration:g}s per route after {a.warmup:g}s warm-up, {incidents} incidents in the store\n")
    print("| Route | Requests | Errors | Throughput | p50 | p95 | p99 | max |")
    print("|---|---|---|---|---|---|---|---|")
    for route in a.routes:
        r = run_route(a.base, route, a.concurrency, a.duration, a.warmup)
        result["routes"].append(r)
        if r["requests"]:
            print(f"| `{r['route']}` | {r['requests']} | {r['errors']} | {r['throughput_rps']:g} req/s | "
                  f"{r['p50_ms']:g} ms | {r['p95_ms']:g} ms | {r['p99_ms']:g} ms | {r['max_ms']:g} ms |")
        else:
            print(f"| `{r['route']}` | 0 | {r['errors']} | - | - | - | - | - |")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"latency-c{a.concurrency}-{datetime.now().strftime('%Y%m%dT%H%M%S')}.json"
    path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"\nraw results: {path.relative_to(ROOT) if path.is_relative_to(ROOT) else path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
