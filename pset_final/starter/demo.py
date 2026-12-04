#!/usr/bin/env python3
"""A tiny demo of the shape of the final workflow: Observe -> Attribute -> Decide.

Not a solution. It uses naive rules where your platform needs evidence links,
an AI step, a lifecycle, persistence and a UI. It only shows what each stage
produces, so you can see where your own code goes.

    python starter/demo.py A
    python starter/demo.py B --objective 0.99
    python starter/demo.py F
"""
from __future__ import annotations

import argparse
import re
from datetime import datetime, timedelta

from load_fixture import load_scenario

EXCLUSIONS = {  # mirrors starter/config/slo.example.yaml; your platform must read it from config
    "canary-route": lambda r: r["is_canary"],
    "mesh-local-rate-limit": lambda r: r["mesh_rejected"],
    "retried-attempt": lambda r: r["attempt_number"] > 1,
}
TIER1 = 14.4
HUMAN_HOLD = timedelta(minutes=30)
EMERGENCY = re.compile(r"^EMERGENCY-")


def observe(reqs, objective):
    kept = [r for r in reqs if not any(f(r) for f in EXCLUSIONS.values())]
    rate = sum(r["outcome"] == "error" for r in kept) / max(len(kept), 1)
    print("OBSERVE")
    print(f"  raw error rate        {sum(r['outcome'] == 'error' for r in reqs) / len(reqs):.2%}")
    for name, f in EXCLUSIONS.items():
        print(f"  excluded by {name:<22} {sum(1 for r in reqs if f(r)):>6}")
    burn = rate / (1 - objective)
    print(f"  user-visible error    {rate:.2%}  ({len(kept)} requests)")
    print(f"  burn rate (5m window) {burn:.1f}x vs tier-1 {TIER1}x  [demo: no long window]")
    return burn


def attribute(data):
    print("ATTRIBUTE")
    revs = sorted(data["config_revisions"], key=lambda c: c["committed_at"])
    if not revs:
        print("  no configuration change in scope -> decline, request review")
        return None
    c = revs[-1]  # naive: latest change. Your platform must use mechanism and evidence (AI step here)
    print(f"  candidate {c['object_kind']}/{c['object_name']} {c['field']}: "
          f"{c['previous_value']} -> {c['current_value']} ({c['commit_sha']}, {c['author']})")
    print(f"  commit message: {c['message']!r}")
    return c


def decide(data, cause):
    print("DECIDE")
    now = datetime.fromisoformat(data["window"]["end"])
    reasons = []
    if cause:
        age = now - datetime.fromisoformat(cause["committed_at"])
        if age < HUMAN_HOLD and not cause["author"].startswith("ci-bot"):
            reasons.append(f"human change {int(age.total_seconds() // 60)} min ago by {cause['author']}")
        if EMERGENCY.match(cause["message"]):
            reasons.append("commit matches the declared emergency pattern")
    for ctl in data["context"].get("controllers", []):
        if ctl.get("self_heal"):
            reasons.append(f"{ctl['name']} self-heal owns {ctl['path']}")
    if cause is None:
        print("  escalate: nothing attributable")
    elif reasons:
        print("  propose roll_back, HOLD for approval:")
        for r in reasons:
            print(f"    - {r}")
    else:
        print("  roll_back is idempotent and reversible: may run (demo stops here)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", nargs="?", default="A")
    ap.add_argument("--objective", type=float, default=0.999)
    a = ap.parse_args()
    data = load_scenario(a.scenario)
    print(f"Scenario {a.scenario}: {data['title']}\n")
    burn = observe(data["requests"], a.objective)
    if burn < 1:
        print("\nUser-visible budget is not burning; the chain can end here.")
    else:
        cause = attribute(data)
        decide(data, cause)
