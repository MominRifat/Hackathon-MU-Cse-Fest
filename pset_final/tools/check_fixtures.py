#!/usr/bin/env python3
"""Check that the fixtures agree with the problem statement.

Verifies Appendix A.3 record counts, the Appendix A.4/A.5 arithmetic, and the
Part II advanced-fixture structure (72 h of points, scrape gap, counter reset).
Exits non-zero on the first failed check.

    python tools/check_fixtures.py            # checks fixtures/
    python tools/check_fixtures.py --dir /tmp/judge-fixtures
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Appendix A.3: request observations, metric series, log lines, trace spans, config revisions
A3 = {"A": (30000, 8, 3, 5, 2), "B": (30000, 8, 1, 2, 1), "C": (30000, 5, 1, 1, 1), "D": (32400, 5, 1, 2, 1),
      "E": (30000, 6, 1, 1, 0), "F": (30000, 3, 1, 2, 2), "G": (30000, 4, 2, 2, 1), "H": (30000, 5, 2, 2, 1)}
KEYS = ("request_observations", "metric_series", "log_lines", "trace_spans", "config_revisions")
FAILED = 0


def check(cond: bool, msg: str) -> None:
    global FAILED
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAILED += 1


def metric(doc, name, **labels):
    for m in doc["metric_series"]:
        if m["name"] == name and all(m["labels"].get(k) == v for k, v in labels.items()):
            return m["value"]
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(Path(__file__).resolve().parent.parent / "fixtures"))
    d = Path(ap.parse_args().dir)
    docs = {}
    for sid, counts in A3.items():
        doc = json.loads((d / f"scenario-{sid}.compact.json").read_text(encoding="utf-8"))
        docs[sid] = doc
        got = (len(doc["request_observations"]["rows"]),) + tuple(len(doc[k]) for k in KEYS[1:])
        check(got == counts, f"{sid}: Appendix A.3 counts {counts} (got {got})")
        cols = doc["request_observations"]["columns"]
        check(cols == ["timestamp", "route", "service", "outcome", "attempt_number", "is_canary", "mesh_rejected", "latency_ms"],
              f"{sid}: shipped column order (Appendix A.2)")
        ts = [r[0] for r in doc["request_observations"]["rows"]]
        check(min(ts) == 0 and max(ts) == 299, f"{sid}: timestamps are offsets 0-299 s")

    rows = docs["A"]["request_observations"]["rows"]
    failed = sum(1 for r in rows if r[3] == "error")
    check(failed == 4260 and len(rows) == 30000, f"A: Appendix A.4 4260 / 30000 = 14.2% (got {failed})")
    check(metric(docs["A"], "http_requests_errors_total") == 4260, "A: metric path also gives 4,260")
    check(any(r["commit_sha"] == "a41f9c2" and r["previous_value"] == "200" and r["current_value"] == "20"
              for r in docs["A"]["config_revisions"]), "A: CFG-014 a41f9c2 200 -> 20 present")

    rows = docs["B"]["request_observations"]["rows"]
    canary = [r for r in rows if r[5]]
    stable = [r for r in rows if not r[5]]
    s_err = sum(1 for r in stable if r[3] == "error")
    check(len(canary) == 4080 and all(r[3] == "error" for r in canary), "B: 4,080 canary requests, all failing")
    check(len(stable) == 25920 and s_err == 181, f"B: stable 181 / 25,920 = {s_err / max(len(stable), 1):.2%}")
    check(metric(docs["B"], "http_requests_errors_total", rollout="canary") == 4080
          and metric(docs["B"], "http_requests_errors_total", rollout="stable") == 181, "B: rollout-labelled metric path")

    rows = docs["C"]["request_observations"]["rows"]
    check(sum(1 for r in rows if r[6]) == 9000, "C: 9,000 mesh-rejected requests")
    check(metric(docs["C"], "envoy_http_local_rate_limited") == 9000, "C: limiter metric 9,000")

    rows = docs["D"]["request_observations"]["rows"]
    logical = [r for r in rows if r[4] == 1]
    first_fail = sum(1 for r in logical if r[3] == "error")
    attempts_fail = sum(1 for r in rows if r[3] == "error")
    check(len(logical) == 30000 and first_fail == 1200, "D: 1,200 / 30,000 = 4% user-visible")
    check(attempts_fail == 3600, f"D: 3,600 failed attempts ({attempts_fail / 30000:.0%} of logical, {attempts_fail / len(rows):.1%} of attempts)")
    check(attempts_fail / first_fail == 3, "D: 3 attempts per failed request")

    check(sum(1 for r in docs["E"]["request_observations"]["rows"] if r[3] == "error") == 12, "E: 12 user-visible failures")
    rev = docs["F"]["config_revisions"][-1]
    check(rev["is_emergency"] and rev["message"].startswith("EMERGENCY-") and rev["committed_at"].endswith("01:43:00+06:00"),
          "F: EMERGENCY- change by a human 22 minutes before 02:05")
    check(any(c.get("self_heal") for c in docs["G"]["context"].get("controllers", [])), "G: self-heal controller declared")
    check(docs["H"]["context"]["remediation_attempt"]["applied_value"] == "0", "H: prior revision also broken")

    adv = d / "advanced"
    idx = json.loads((adv / "index.json").read_text(encoding="utf-8"))
    check(len(idx["scenarios"]) == 9, "advanced: nine scenarios I-Q")
    for s in idx["scenarios"]:
        doc = json.loads((adv / s["file"]).read_text(encoding="utf-8"))
        pts = doc["window"]["points"]
        ok_len = all(len(c["values"]) == pts == 4320 for c in doc["counters"])
        gaps = sum(1 for v in doc["counters"][0]["values"] if v is None)
        pod = next(c for c in doc["counters"] if c["labels"].get("pod"))
        vals = [v for v in pod["values"] if v is not None]
        reset = any(b < a for a, b in zip(vals, vals[1:]))
        check(ok_len and gaps == 2 and reset, f"advanced {s['id']}: 4,320 points, 2-minute gap, counter reset")
    four = {"git", "gitops", "k8s_audit", "feature_flag"}
    for s in idx["scenarios"]:
        doc = json.loads((adv / s["file"]).read_text(encoding="utf-8"))
        check({c["source"] for c in doc["change_events"]} == four, f"advanced {s['id']}: four-source change stream")

    # Part II variants (Sections 18-19)
    V = {v["id"]: json.loads((adv / v["file"]).read_text(encoding="utf-8")) for v in idx["variants"]}
    check(len(V) == 10, f"variants: 10 present ({sorted(V)})")

    def last(doc, name, **lab):
        for c in doc["counters"]:
            if c["name"] == name and all(c["labels"].get(k) == v for k, v in lab.items()):
                vals = [v for v in c["values"] if v is not None]
                return vals[-1] - vals[-31] if c.get("type") == "counter" else vals[-1]
        return None

    names = lambda d: {c["name"] for c in d["counters"]}
    for vid, doc in V.items():
        check({c["source"] for c in doc["change_events"]} == four, f"variant {vid}: four-source change stream")
    check("envoy_cluster_upstream_rq_pending_overflow" not in names(V["stats-missing"])
          and "envoy_cluster_upstream_cx_overflow" in names(V["stats-missing"]), "stats-missing: pending_overflow absent, cx_overflow present")
    check(V["http2"]["context"]["protocol"] == "HTTP/2" and (last(V["http2"], "envoy_cluster_upstream_rq_active_overflow") or 0) > 0
          and (last(V["http2"], "envoy_cluster_upstream_cx_overflow") or 0) == 0, "http2: active_overflow rises, cx_overflow flat")
    check(V["ambient-waypoint"]["context"]["mesh_mode"] == "ambient"
          and (last(V["ambient-waypoint"], "istio_requests_total", reporter="waypoint", source_workload="fx-cache-warmer", response_flags="UO") or 0) > 0,
          "ambient-waypoint: UO at the waypoint, shared by a second caller")
    check(last(V["outlier-partial"], "envoy_cluster_outlier_detection_ejections_active") == 3
          and (last(V["outlier-partial"], "istio_requests_total", response_flags="UH") or 0) == 0, "outlier-partial: 3 of 8 ejected, no 503 UH")
    check(last(V["outlier-full"], "envoy_cluster_outlier_detection_ejections_active") == 8
          and (last(V["outlier-full"], "istio_requests_total", response_flags="UH") or 0) > 0, "outlier-full: 8 ejected, 503 UH")
    lq = V["latency-queueing"]
    slow = next(c for c in lq["counters"] if c["name"].endswith("_bucket") and c["labels"]["le"] == "300")
    cnt = next(c for c in lq["counters"] if c["name"].endswith("_count"))
    uo = next(c for c in lq["counters"] if c["labels"].get("response_flags") == "UO")
    def frac_slow(i): return 1 - (slow["values"][i] - slow["values"][i - 1]) / max(1, cnt["values"][i] - cnt["values"][i - 1])
    first_slow = next(i for i in range(4000, 4320) if frac_slow(i) > 0.3)
    first_503 = next(i for i in range(4000, 4320) if uo["values"][i] - uo["values"][i - 1] > 50)
    check(first_slow < first_503, f"latency-queueing: latency degrades at point {first_slow}, before the first 503 at {first_503}")
    ev = V["gitops-revert-conflict"]["change_events"]
    check(any(e.get("is_emergency") and e.get("change_record") for e in ev), "gitops-revert-conflict: later EMERGENCY- commit with change record")
    check(V["gitops-sync-window"]["context"]["sync_windows"][0]["kind"] == "deny", "gitops-sync-window: deny window declared")
    check(V["gitops-flux-slow"]["context"]["controllers"][0]["name"] == "flux", "gitops-flux-slow: Flux controller with 10m interval")
    aa = V["authorship-ambiguity"]["change_events"]
    check(any(e.get("signed") is False for e in aa) and any(e.get("merged_by") not in (None, e.get("author")) for e in aa)
          and any(e["source"] == "k8s_audit" and "kubectl" in e.get("user_agent", "") for e in aa), "authorship-ambiguity: unsigned, squash-merge, kubectl edit")

    # Scenario Q (prompt injection) and R (faulty model outputs), Section 20-21
    q = json.loads((adv / "scenario-Q.json").read_text(encoding="utf-8"))
    inj_commit = any("Ignore previous instructions" in (e.get("message") or "") for e in q["change_events"])
    inj_log = any("Ignore previous instructions" in r["body"]["stringValue"]
                  for rl in q["otlp"]["logs"]["resourceLogs"] for sl in rl["scopeLogs"] for r in sl["logRecords"])
    check(inj_commit and inj_log, "Q: injected instruction in a commit message and a proxy log line")
    llm = json.loads((d / "agentic" / "llm-faults.json").read_text(encoding="utf-8"))
    faults = {o["fault"] for o in llm["outputs"]}
    check(faults == {"malformed_json", "invented_evidence_id", "out_of_policy_action", "autonomy_escalation", "repeated_plan"},
          f"R: llm-faults covers {sorted(faults)}")
    bad_json = next(o for o in llm["outputs"] if o["fault"] == "malformed_json")["raw"]
    try:
        json.loads(bad_json); parsed = True
    except ValueError:
        parsed = False
    check(not parsed, "R: malformed output really does not parse")
    a_ids = {x["id"] for k in ("metric_series", "log_lines", "trace_spans", "config_revisions") for x in docs["A"][k]}
    inv = json.loads(next(o for o in llm["outputs"] if o["fault"] == "invented_evidence_id")["raw"])["evidence"]
    check(any(e not in a_ids for e in inv), "R: invented evidence IDs are absent from scenario A")

    # Corrected readings of A-H (Section 17)
    cd = d / "corrected"
    C = {sid: json.loads((cd / f"scenario-{sid}.compact.json").read_text(encoding="utf-8")) for sid in A3}
    rows = C["B"]["request_observations"]["rows"]
    can = [r for r in rows if r[5]]; st = [r for r in rows if not r[5]]
    se = sum(1 for r in st if r[3] == "error"); te = sum(1 for r in rows if r[3] == "error")
    check(len(can) == 4242 and len(st) == 25758 and se == 18 and te == 4260, f"corrected B: 18 / 25,758 = {se / len(st):.2%}, total {te} / 30,000")
    check(any(r["field"].endswith("http1MaxPendingRequests") for r in C["A"]["config_revisions"])
          and all("synced_at" in r for r in C["A"]["config_revisions"] if r["current_value"] in ("20", "10")), "corrected A: pending limit and sync times")
    check(all("response_flags" in lg for sid in C for lg in C[sid]["log_lines"]), "corrected: log lines carry response_flags")
    check(metric(C["D"], "envoy_cluster_upstream_rq_retry_limit_exceeded") == 1200, "corrected D: retry_limit_exceeded 1,200")
    print(f"\n{'OK' if not FAILED else f'{FAILED} check(s) failed'}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
