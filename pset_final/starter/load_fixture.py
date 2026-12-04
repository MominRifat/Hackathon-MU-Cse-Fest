#!/usr/bin/env python3
"""Minimal fixture loader for CHA-BAGAN OPS AI (Appendix A.2).

This is a starting point, not a solution: it only turns the shipped compact
files into named-field records with absolute timestamps. Computing the
indicator, exclusions, burn rate, attribution and everything after that is
your work (Sections 5 and 6).

    python starter/load_fixture.py A            # summary of scenario A
    python starter/load_fixture.py advanced/I   # summary of advanced scenario I
    python starter/load_fixture.py variants/http2      # a Part II variant
    python starter/load_fixture.py corrected/B         # scenario B on the Section 17 readings
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def load_scenario(sid: str, corrected: bool = False) -> dict:
    """Load a Part I scenario and expand request rows into named-field records."""
    folder = FIXTURES / "corrected" if corrected else FIXTURES
    data = json.loads((folder / f"scenario-{sid}.compact.json").read_text(encoding="utf-8"))
    start = datetime.fromisoformat(data["window"]["start"])
    columns = data["request_observations"]["columns"]
    data["requests"] = [
        {**dict(zip(columns, row)), "id": f"REQ-{n:05d}",
         "timestamp": (start + timedelta(seconds=row[0])).isoformat()}
        for n, row in enumerate(data["request_observations"]["rows"], start=1)
    ]
    return data


def load_advanced(sid: str) -> dict:
    """Load a Part II scenario (72 h counters, OTLP replay, change events)."""
    return json.loads((FIXTURES / "advanced" / f"scenario-{sid}.json").read_text(encoding="utf-8"))


def load_variant(name: str) -> dict:
    """Load a Part II variant from fixtures/advanced/variants/."""
    return json.loads((FIXTURES / "advanced" / "variants" / f"{name}.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "A"
    if arg.startswith(("advanced/", "variants/")):
        kind, name = arg.split("/", 1)
        d = load_advanced(name) if kind == "advanced" else load_variant(name)
        print(d["title"], d["window"])
        print(len(d["counters"]), "counter series;", len(d["change_events"]), "change events")
    else:
        corrected = arg.startswith("corrected/")
        d = load_scenario(arg.split("/", 1)[-1], corrected=corrected)
        print(d["title"], d["window"])
        print(d["requests"][0])
        print({k: len(d[k]) for k in ("metric_series", "log_lines", "trace_spans", "config_revisions")})
