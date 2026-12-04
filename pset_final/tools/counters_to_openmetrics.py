#!/usr/bin/env python3
"""Convert an advanced scenario's 72 h counters to OpenMetrics text for Prometheus backfill.

    python tools/counters_to_openmetrics.py I > scenario-I.om
    python tools/counters_to_openmetrics.py outlier-full > outlier-full.om   # a variant
    promtool tsdb create-blocks-from openmetrics scenario-I.om ./data   # then mount ./data into Prometheus

Scrape-gap points (null) are omitted, so the gap stays visible to a no-data alert.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "advanced"


def esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"')


def main() -> None:
    sid = sys.argv[1] if len(sys.argv) > 1 else "I"
    path = FIXTURES / "variants" / f"{sid}.json" if not (FIXTURES / f"scenario-{sid}.json").exists() else FIXTURES / f"scenario-{sid}.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    start = datetime.fromisoformat(doc["window"]["start"]).timestamp()
    step = doc["window"]["step_seconds"]
    out = sys.stdout
    seen = set()
    for s in sorted(doc["counters"], key=lambda c: c["name"]):
        name = s["name"]
        family = name[:-6] if name.endswith("_total") else name
        if name not in seen:
            kind = "counter" if name.endswith("_total") else ("histogram" if "_bucket" in name or name.endswith("_count") else "gauge")
            if kind == "counter":
                out.write(f"# TYPE {family} counter\n")
            elif s.get("type") == "gauge":
                out.write(f"# TYPE {name} gauge\n")
            seen.add(name)
        labels = ",".join(f'{k}="{esc(str(v))}"' for k, v in sorted(s["labels"].items()))
        for i, v in enumerate(s["values"]):
            if v is not None:
                out.write(f"{name}{{{labels}}} {v} {int(start + i * step)}\n")
    out.write("# EOF\n")


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        pass
