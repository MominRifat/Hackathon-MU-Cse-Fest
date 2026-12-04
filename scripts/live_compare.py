#!/usr/bin/env python3
"""R7 check: the same advanced scenario analysed from the fixture adapters and from the live stack.

    python scripts/live_load.py I          # first: load I into Prometheus (:9091), Loki and Tempo
    python scripts/live_compare.py I

Prints the verdict (attribution, mechanisms, paging, onset, decision, verification) from both runs
and exits 1 if it differs; then every other field that differs, as evidence differences.
Live gaps that the fixture does not have (a breaker open, exemplars dropped by Prometheus) are
reported, not hidden: they are the pipeline faults R7 asks the platform to notice.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

LIVE_ENV = {"CHABAGAN_METRICS_ADAPTER": "prometheus", "CHABAGAN_LOGS_ADAPTER": "loki",
            "CHABAGAN_TRACES_ADAPTER": "tempo", "CHABAGAN_PROMETHEUS_URL": "http://127.0.0.1:9091"}


def pick(path: str, doc):
    for part in path.split("."):
        if isinstance(doc, dict):
            doc = doc.get(part)
        elif isinstance(doc, list) and part.isdigit() and int(part) < len(doc):
            doc = doc[int(part)]
        else:
            return None
    return doc


VOLATILE = {"link", "duration_ms", "query_budget", "_changes"}  # where and how fast, not what was found


def canon(doc):
    """Drop volatile fields and put lists in a stable order, so only findings are compared."""
    if isinstance(doc, dict):
        return {k: canon(v) for k, v in doc.items() if k not in VOLATILE}
    if isinstance(doc, list):
        items = [canon(x) for x in doc]
        return sorted(items, key=lambda x: json.dumps(x, sort_keys=True, default=str))
    return doc


def flatten(doc, prefix: str = "") -> dict:
    out = {}
    if isinstance(doc, dict) and doc:
        for k, v in doc.items():
            out.update(flatten(v, f"{prefix}{k}."))
    elif isinstance(doc, list) and doc and all(isinstance(x, dict) for x in doc):
        for i, v in enumerate(doc):
            out.update(flatten(v, f"{prefix}{i}."))
    else:
        out[prefix[:-1]] = doc
    return out


def analyse(scenario: str, live: bool) -> dict:
    from chabagan.bootstrap import build
    saved = {k: os.environ.get(k) for k in LIVE_ENV}
    try:
        for k, v in LIVE_ENV.items():
            if live:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            p = build(db_path=str(Path(tmp) / "cmp.db"))
            return json.loads(json.dumps(p.advanced(scenario), default=str))
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


VERDICT = ("attribute.status", "attribute.primary.id", "attribute.confidence", "observe.paging",
           "observe.onset.at", "decide.recommendation", "decide.autonomy", "decide.incident_status",
           "verify.cause_removed", "verify.symptom_resolved", "ended")


def verdict(r: dict) -> dict:
    out = {k: pick(k, r) for k in VERDICT}
    out["attribute.mechanisms"] = sorted(m.get("id") for m in pick("attribute.mechanisms", r) or [])
    return out


def main() -> int:
    scenario = sys.argv[1] if len(sys.argv) > 1 else "I"
    fixture, live = analyse(scenario, False), analyse(scenario, True)
    va, vb = verdict(fixture), verdict(live)
    print(f"scenario {scenario}: verdict")
    for k in va:
        mark = "same" if va[k] == vb[k] else "DIFFERS"
        print(f"  {mark:<8}{k}: {json.dumps(va[k], default=str)[:90]}"
              + ("" if va[k] == vb[k] else f"  (live {json.dumps(vb[k], default=str)[:90]})"))
    a, b = flatten(canon(fixture)), flatten(canon(live))
    diffs = [(k, a.get(k), b.get(k)) for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)]
    print(f"evidence: {len(a)} fields compared, {len(diffs)} differ")
    for k, x, y in diffs:
        print(f"  {k}")
        print(f"    fixture: {json.dumps(x, default=str)[:200]}")
        print(f"    live:    {json.dumps(y, default=str)[:200]}")
    if any(k.startswith(("collect.traces", "correlate.joins.spans", "correlate.routes")) for k, _, _ in diffs):
        print("note: the Collector's tail sampler keeps every error trace and samples the rest, so the live")
        print("      span counts are lower than the fixture's; error spans and evidence ids are unaffected.")
    return 1 if va != vb else 0


if __name__ == "__main__":
    sys.exit(main())
