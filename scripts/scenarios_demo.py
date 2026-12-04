#!/usr/bin/env python3
"""14D failure injection: replay the eight baseline scenarios (A-H) and record what the platform did.

    python scripts/scenarios_demo.py                 # Part I reading of the shipped fixtures
    python scripts/scenarios_demo.py --corrected     # Section 17 corrected reading
    python scripts/scenarios_demo.py --fixtures path/to/regenerated   # another seed

For each scenario a fresh platform (SQLite file, outbox, one worker) is given the fixture and nothing
else. The script only does what an operator would: confirm the attribution, ask for a plan, approve when
the platform asks for approval, ask for verification, close. It never tells the platform what the fault
is, and it asserts nothing: it writes down what happened, including refusals and escalations.

The last part is the replay-integrity demonstration: two identical submissions with the same idempotency
key, sent at the same moment through two platform instances that share one store, produce one effect
and two records.

Raw results: data/scenarios/result-<reading>.json (every history event with its timestamp).
"""
from __future__ import annotations

import argparse
import json
import os
import platform as host
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WORK = ROOT / "data" / "scenarios"
SRE = ("nadia.rahman", "sre-oncall")
IC = ("imran.k", "incident-commander")
SCENARIOS = "ABCDEFGH"


def build_platform(db: Path, scenario: str, corrected: bool, fixtures):
    from chabagan.adapters.clock import ManualClock
    from chabagan.bootstrap import build

    probe = build(db_path=":memory:", corrected=corrected, fixtures=fixtures)
    clock = ManualClock(probe.scenarios.load(scenario).context.decision_time)
    return build(db_path=str(db), corrected=corrected, fixtures=fixtures, clock=clock)


def drain(worker) -> int:
    n = 0
    for _ in range(50):
        done = worker.run_once()
        n += len(done)
        if not done:
            break
    return n


def run_scenario(sid: str, corrected: bool, fixtures) -> dict:
    """Drive one incident as an operator would and return what the platform recorded."""
    from chabagan.core.errors import DomainError

    db = WORK / f"scenario-{sid}.db"
    for f in WORK.glob(f"scenario-{sid}.db*"):
        f.unlink()
    p = build_platform(db, sid, corrected, fixtures)
    svc, worker = p.service, p.make_worker(f"worker-{sid}")
    title = next((s.get("title") or s.get("name") or "" for s in p.scenarios.list() if s.get("id") == sid), "")
    out: dict = {"scenario": sid, "title": title, "operator_steps": []}

    def note(step: str, result: str) -> None:
        out["operator_steps"].append({"step": step, "result": result})

    iid = svc.open_incident(sid)
    v = svc.get(iid)
    ind, att = v["indicator"], v["attribution"]
    bad, total = ind["requests_path"]["user_visible"]
    raw_bad, raw_total = ind["requests_path"]["raw"]
    out["detected"] = {
        "incident": iid, "severity": v["severity"], "raw": f"{raw_bad}/{raw_total}",
        "user_visible": f"{bad}/{total}", "sli": ind["requests_path"]["sli"], "paths_agree": ind["paths_agree"],
        "excluded": {e["rule"]: e["removed_requests"] for e in ind["exclusions"] if e["removed_requests"]},
        "pages": ind["burn"]["pages"], "highest_tier": ind["burn"]["highest_tier"],
        "burn": ind["burn"]["tiers"][0]["long"] if ind["burn"]["tiers"] else None}
    out["attributed"] = {k: att.get(k) for k in ("status", "object", "field", "previous_value", "current_value",
                                                 "change_event", "author", "mechanism", "summary")}
    out["attributed"]["evidence"] = {k: len(x) for k, x in (att.get("evidence") or {}).items()}
    out["attributed"]["ruled_out"] = len(att.get("ruled_out") or att.get("alternatives") or [])

    out["plans"] = []
    try:
        if att.get("status") == "attributed":
            svc.confirm_attribution(iid, *SRE)
            note("confirm attribution", "confirmed by sre-oncall")
        else:
            # The platform declined to name a configuration cause. The reviewer accepts what it did find
            # (its own kind, workload or correlated change) and supplies nothing of their own.
            svc.confirm_attribution(iid, *SRE, change_event=att.get("change_event"), workload=att.get("workload"),
                                    kind=att.get("kind"), note="reviewer accepts the platform's stated finding")
            note("review declined attribution", f"reviewer accepted the platform's finding: {att.get('kind')}"
                 + (f", workload {att['workload']}" if att.get("workload") else "")
                 + (f", change {att['change_event']}" if att.get("change_event") else ""))
        tried: set[str] = set()
        for _ in range(4):  # a failed verification returns to planning with the next rung
            status = svc.get(iid)["status"]
            if status in ("ATTRIBUTED", "PLANNING"):
                svc.plan(iid)
            elif status not in ("AWAITING_APPROVAL", "EXECUTING"):
                break
            steps = (svc.get(iid).get("plan") or {}).get("steps") or []
            out["plans"].append([{"action": s["action"], "target": s["target"], "field": s.get("field"),
                                  "to_value": s.get("to_value"), "verdict": s.get("verdict"), "via": s.get("via"),
                                  "held_by": [g["guard"] for g in s.get("guards", []) if g["verdict"] != "pass"]}
                                 for s in steps])
            note("plan", f"{len(steps)} steps: " + ", ".join(f"{s['action']} ({s.get('verdict')})" for s in steps))
            now = svc.get(iid)
            for e in now["executed"]:  # a step every guard passed is applied with the plan, without a human
                if e["idempotency_key"] not in tried:
                    tried.add(e["idempotency_key"])
                    note(f"execute {e['action']} {e['target']}",
                         f"every guard passed: applied without approval -> {now['status']}")
            for s in steps:
                if svc.get(iid)["status"] in ("VERIFYING", "RESOLVED", "ESCALATED"):
                    break
                key, label = s["idempotency_key"], f"{s['action']} {s['target']}"
                if key in tried:
                    continue
                tried.add(key)
                try:
                    svc.queue_execution(iid, key, "chabagan-agent", "platform")
                    drain(worker)
                    note(f"execute {label}", f"applied by the worker without approval -> {svc.get(iid)['status']}")
                except DomainError as exc:
                    note(f"execute {label}", f"refused: {exc.code}")
                    if svc.get(iid)["status"] == "ESCALATED":
                        break
                    if exc.code in ("APPROVAL_REQUIRED", "RECENT_HUMAN_CHANGE"):
                        try:
                            svc.decide_approval(iid, key, *IC)
                            svc.queue_execution(iid, key, *IC)
                            drain(worker)
                            note(f"approve and execute {label}",
                                 f"approved by incident-commander, applied by the worker -> {svc.get(iid)['status']}")
                        except DomainError as exc2:
                            note(f"approve and execute {label}", f"refused: {exc2.code} - {exc2.message}")
            if svc.get(iid)["status"] != "VERIFYING":
                break
            ver = svc.verify(iid)
            note("verify", f"recovered={ver.get('recovered')}, SLI {ver.get('sli_before'):.4f} -> "
                           f"{ver.get('sli_after'):.4f} (simulated={ver.get('simulated')})")
            if ver.get("recovered"):
                closed = svc.close(iid, *IC, note="recovered and verified")
                note("close", f"{closed.get('status')} by incident-commander")
                break
    except DomainError as exc:
        note("stopped", f"{exc.code} - {exc.message}")

    final = svc.get(iid)
    hist = svc.history(iid)
    out["final"] = {"status": final["status"], "budget_consumed": final.get("budget_consumed"),
                    "escalations": [e.get("reason") for e in final.get("escalations") or []],
                    "executed": [f"{e['action']} {e['target']} {e.get('field') or ''}: {e['before']} -> {e['after']}"
                                 f"{' (simulated)' if e.get('simulated') else ''}" for e in final["executed"]]}
    out["history"] = [{"seq": h["seq"], "at": h["at"], "type": h["type"], "actor": h["actor"], "kind": h["kind"],
                       "note": h["note"]} for h in hist]
    p.store.close()
    return out


def replay_integrity(corrected: bool, fixtures) -> dict:
    """Two identical submissions, same key, same instant, through two instances that share one store.

    `queued` is the path the API uses (admission now, the worker applies; two workers then race for the
    message). `inline` calls the execution itself from both instances at once."""
    out: dict = {}
    for mode in ("queued", "inline"):
        db = WORK / f"replay-{mode}.db"
        for f in WORK.glob(f"replay-{mode}.db*"):
            f.unlink()
        a = build_platform(db, "A", corrected, fixtures)
        b = build_platform(db, "A", corrected, fixtures)  # a second instance on the same store
        iid = a.service.open_incident("A")
        a.service.confirm_attribution(iid, *SRE)
        a.service.plan(iid)
        key = a.service.get(iid)["plan"]["steps"][0]["idempotency_key"]
        a.service.decide_approval(iid, key, *IC)

        def together(calls) -> list:
            gate, res = threading.Barrier(len(calls)), [None] * len(calls)

            def run(i: int, fn) -> None:
                gate.wait()
                try:
                    res[i] = fn()
                except Exception as exc:  # noqa: BLE001 - recorded, not hidden
                    res[i] = {"error": f"{type(exc).__name__}: {exc}"}

            threads = [threading.Thread(target=run, args=(i, fn)) for i, fn in enumerate(calls)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            return res

        if mode == "queued":
            answers = together([lambda p=p, i=iid, k=key: p.service.queue_execution(i, k, *IC) for p in (a, b)])
            workers = [a.make_worker("worker-1"), b.make_worker("worker-2")]
            processed = together([lambda w=w: drain(w) for w in workers])
        else:
            answers = together([lambda p=p, i=iid, k=key: p.service.execute(i, k, *IC) for p in (a, b)])
            processed = None
        hist = a.service.history(iid)
        records = [h["type"] for h in hist if h["type"] in ("action_queued", "action_executed", "action_replayed")]
        third = a.service.queue_execution(iid, key, *IC)
        executed = a.service.get(iid)["executed"]
        r = {"incident": iid, "idempotency_key": key, "submissions": 2,
             "answers": [x.get("error") or ("duplicate (replayed)" if x.get("replayed") else
                                            "queued" if x.get("queued") else "applied") for x in answers],
             "messages_processed_per_worker": processed, "effects": records.count("action_executed"),
             "records": records, "state_after": executed[0]["after"] if executed else None,
             "third_submission": "replayed" if third.get("replayed") else "applied"}
        clean = not any("error" in x for x in answers)
        r["passed"] = r["effects"] == 1 and records.count("action_replayed") == 1 and clean \
            and r["third_submission"] == "replayed"
        out[mode] = r
        a.store.close()
        b.store.close()
    out["passed"] = all(out[m]["passed"] for m in ("queued", "inline"))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--corrected", action="store_true", help="Section 17 corrected reading")
    ap.add_argument("--fixtures", type=Path, help="a regenerated fixture directory (another seed)")
    ap.add_argument("--scenarios", default=SCENARIOS)
    a = ap.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ.update({"CHABAGAN_WORKER": "external", "CHABAGAN_NOTIFY_FILE": str(WORK / "notifications.jsonl"),
                       "CHABAGAN_GITOPS_DIR": str(WORK / "gitops")})
    reading = "corrected" if a.corrected else "part1"
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True)
    dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT, capture_output=True,
                           text=True)
    result = {"started": datetime.now(timezone.utc).isoformat(timespec="seconds"), "reading": reading,
              "fixtures": str(a.fixtures) if a.fixtures else "pset_final/fixtures (shipped, seed 20261203)",
              "commit": commit.stdout.strip(), "uncommitted_changes": bool(dirty.stdout.strip()),
              "python": host.python_version(), "os": host.platform(),
              "scenarios": []}

    print(f"reading: {reading}\n")
    print("| | Detected | Attributed to | What the platform did | Final |")
    print("|---|---|---|---|---|")
    for sid in a.scenarios:
        r = run_scenario(sid, a.corrected, a.fixtures)
        result["scenarios"].append(r)
        d, at, f = r["detected"], r["attributed"], r["final"]
        det = f"{d['severity']}, {d['user_visible']} failed, burn {d['burn']:.1f}x" if d["burn"] is not None \
            else f"{d['severity']}, {d['user_visible']} failed"
        if d["excluded"]:
            det += ", excluded " + ", ".join(f"{n} {k}" for k, n in d["excluded"].items())
        cause = f"{at['object']} {at['field']}: {at['previous_value']} -> {at['current_value']} " \
                f"({at['change_event']})" if at["status"] == "attributed" else f"declined ({at['mechanism']})"
        did = "; ".join(f"{s['step']}: {s['result']}" for s in r["operator_steps"]
                        if s["step"].startswith(("review", "execute", "approve", "verify", "stopped")))
        print(f"| {sid} | {det} | {cause} | {did or '-'} | {f['status']} |")

    rp = replay_integrity(a.corrected, a.fixtures)
    result["replay_integrity"] = rp
    print()
    print("replay integrity: 2 identical submissions at the same instant through 2 instances on one store")
    for mode in ("queued", "inline"):
        r = rp[mode]
        print(f"  {mode}: answers {r['answers']}, effects {r['effects']}, records {r['records']}, "
              f"a third submission: {r['third_submission']} -> {'PASS' if r['passed'] else 'FAIL'}")
    result["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    path = WORK / f"result-{reading}.json"
    path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    print(f"raw results: {path.relative_to(ROOT)}")
    return 0 if rp["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
