#!/usr/bin/env python3
"""14A on real processes: a rolling release of this application, and a rollback through the R5 path.

    python scripts/release_demo.py            # about 3 minutes; add --keep to leave everything running

What it starts (all local, no Docker): api-1 on :8001 and api-2 on :8002 at v1, one worker, and a load
generator that sends user traffic to both instances the way a load balancer does (a request that cannot
connect is retried on the other instance; what the user finally gets is what is counted).

  1. Good release v1.1: api-1 is replaced, baked, then api-2. No user-visible failure is expected.
  2. Bad release v2 (a declared, injected defect: every second /scenarios request answers 500):
     api-1 is replaced, the bake gate sees v2 failing and stops the rollout - api-2 never gets v2.
     The platform opens an incident about itself; it is attributed to the release change.
  3. Rollback through R5: executing roll_back without approval is refused (a human released v2
     minutes ago); after approval the worker moves api-1 back; the same key again is a replay;
     verification waits for the hold, then confirms the platform's own SLI; a human closes.

Every result is measured on this machine and written, with timestamps, to data/release/demo-result.json.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WORK = ROOT / "data" / "release"
SRE = {"actor": "nadia.rahman", "role": "sre-oncall"}
IC = {"actor": "imran.k", "role": "incident-commander"}


def call(base: str, method: str, path: str, body: dict | None = None, timeout: float = 30.0):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - local instances
            return r.status, json.loads(r.read().decode() or "null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "null")


class Client:
    """Talks to whichever instance is up (an instance being replaced is expected to be away)."""

    def __init__(self, bases: list[str]):
        self.bases = bases

    def __call__(self, method: str, path: str, body: dict | None = None):
        last = None
        for _ in range(40):
            for base in self.bases:
                try:
                    return call(base, method, path, body)
                except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:
                    last = exc
            time.sleep(0.5)
        raise RuntimeError(f"no instance answered {method} {path}: {last}")


class Load(threading.Thread):
    """User traffic through a client-side load balancer: round robin, retry a refused connection on the
    other instance. Counts what the user finally saw, per phase."""

    def __init__(self, bases: list[str], rps: float = 10.0):
        super().__init__(daemon=True)
        self.bases, self.gap, self.stop_flag = bases, 1.0 / rps, False
        self.phase = "warm-up"
        self.counts: dict[str, dict] = {}

    def run(self) -> None:
        n = 0
        while not self.stop_flag:
            n += 1
            route = "/scenarios" if n % 2 else "/incidents"
            first = (n // 2) % len(self.bases)  # every route reaches every instance (not tied to n's parity)
            status = 0
            for k in range(len(self.bases)):
                try:
                    status, _ = call(self.bases[(first + k) % len(self.bases)], "GET", route, timeout=5)
                    break
                except (urllib.error.URLError, ConnectionError, TimeoutError, json.JSONDecodeError):
                    status = 0  # this instance is away: the balancer tries the next one
            c = self.counts.setdefault(self.phase, {"requests": 0, "failed": 0, "no_instance": 0})
            c["requests"] += 1
            c["failed"] += status >= 500 or status == 0
            c["no_instance"] += status == 0
            time.sleep(self.gap)


def wait_for(what: str, fn, seconds: float, every: float = 1.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(every)
    raise TimeoutError(f"timed out after {seconds:g}s waiting for {what}")


def stop_worker(work: Path) -> None:
    """Stop the worker a previous run left behind (--keep), so its database file can be replaced."""
    pid_file = work / "worker.pid"
    if pid_file.exists():
        pid = pid_file.read_text().strip()
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/PID", pid, "/T", "/F"], capture_output=True)
        else:
            subprocess.run(["kill", pid], capture_output=True)
        pid_file.unlink()
        time.sleep(1)


def reset_state(work: Path) -> None:
    """A run starts from an empty store, so everything keyed by that store's ids goes with it: the Git
    working copies of the sagas and the notification file. (Git marks its objects read-only on Windows.)"""
    def writable(fn, path, _exc):
        os.chmod(path, stat.S_IWRITE)
        fn(path)

    for f in work.glob("demo.db*"):
        f.unlink()
    shutil.rmtree(work / "gitops", onerror=writable) if (work / "gitops").exists() else None
    (work / "notifications.jsonl").unlink(missing_ok=True)


def versions(api: Client) -> dict:
    return {i["name"]: i["version"] for i in api("GET", "/releases")[1]["deployment"]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true", help="leave the instances and the worker running")
    ap.add_argument("--rps", type=float, default=10.0)
    a = ap.parse_args()

    WORK.mkdir(parents=True, exist_ok=True)
    db = WORK / "demo.db"
    env = {"CHABAGAN_DB": str(db), "CHABAGAN_DEPLOYER": "local", "CHABAGAN_WORKER": "external",
           "CHABAGAN_NOTIFY_FILE": str(WORK / "notifications.jsonl"), "CHABAGAN_GITOPS_DIR": str(WORK / "gitops")}
    os.environ.update(env)
    from chabagan.adapters.release_local import LocalProcessDeployer  # noqa: E402
    from chabagan.bootstrap import load_runtime  # noqa: E402

    r = load_runtime()["release"]
    deployer = LocalProcessDeployer(ROOT / r["state_file"], r["instances"])
    deployer.stop_all()
    stop_worker(WORK)
    reset_state(WORK)
    bases = [deployer.url(i["name"]) for i in r["instances"]]
    api, load, worker = Client(bases), Load(bases, a.rps), None
    result: dict = {"started": datetime.now(timezone.utc).isoformat(), "settings": r, "steps": []}

    def step(title: str, **data) -> None:
        print(f"\n== {title}")
        for k, v in data.items():
            print(f"   {k}: {json.dumps(v, default=str)[:300]}")
        result["steps"].append({"step": title, "at": datetime.now(timezone.utc).isoformat(), **data})

    try:
        deployer.stop_all()
        print("starting api-1 and api-2 at v1 and one worker ...")
        deployer.start_all("v1")
        worker = subprocess.Popen([sys.executable, "-m", "chabagan.worker", "--name", "worker-1"], cwd=str(ROOT),
                                  env={**os.environ}, stdout=open(WORK / "worker.log", "ab"),
                                  stderr=subprocess.STDOUT)
        (WORK / "worker.pid").write_text(str(worker.pid))
        load.start()
        time.sleep(5)
        step("baseline", deployment=versions(api))

        # ---------------------------------------------------------------- 1. a good release
        load.phase = "release v1.1"
        code, rel = api("POST", "/releases", {**SRE, "version": "v1.1", "message": "release v1.1"})
        assert code == 201, rel
        good = wait_for("v1.1 to complete", lambda: (lambda v: v if v["status"] in ("COMPLETED", "HALTED", "FAILED")
                                                       else None)(api("GET", f"/releases/{rel['id']}")[1]), 240, 2)
        step("good release v1.1", status=good["status"], deployment=versions(api),
             history=[f"{h['event']}: {h['note']}" for h in good["history"]], traffic=load.counts.get(load.phase))
        assert good["status"] == "COMPLETED", good["status"]

        # ---------------------------------------------------------------- 2. a bad release
        load.phase = "release v2"
        code, rel = api("POST", "/releases", {**SRE, "version": "v2", "message": "release v2"})
        assert code == 201, rel
        bad = wait_for("v2 to be halted", lambda: (lambda v: v if v["status"] in ("COMPLETED", "HALTED", "FAILED")
                                                     and (v["status"] != "HALTED" or v["incident_id"]) else None)(
            api("GET", f"/releases/{rel['id']}")[1]), 240, 2)
        iid = bad["incident_id"]
        inc = api("GET", f"/incidents/{iid}")[1]
        at = inc["attribution"]
        step("bad release v2 halted by the gate", status=bad["status"], deployment=versions(api),
             halt=next(h["note"] for h in bad["history"] if h["event"] == "release_halted"), incident=iid,
             attribution={k: at[k] for k in ("status", "object", "field", "previous_value", "current_value",
                                             "change_event", "author")},
             evidence={k: len(v) for k, v in at["evidence"].items()}, traffic=load.counts.get(load.phase))
        assert bad["status"] == "HALTED" and at["status"] == "attributed"

        # ---------------------------------------------------------------- 3. rollback through R5
        load.phase = "rollback"
        api("POST", f"/incidents/{iid}/attribution", {**SRE, "decision": "confirm"})
        plan = api("POST", f"/incidents/{iid}/plans", {})[1]["incident"]["plan"]["steps"][0]
        key = plan["idempotency_key"]
        code, refused = api("POST", f"/incidents/{iid}/actions", {"actor": "chabagan-agent", "role": "platform",
                                                                 "idempotency_key": key})
        step("rollback without approval is refused", http=code, error=refused.get("error"),
             message=refused.get("message"), deployment=versions(api),
             plan_step={k: plan[k] for k in ("action", "target", "field", "to_value")})
        assert code == 409 and versions(api)["api-1"] == "v2"
        api("POST", f"/incidents/{iid}/approvals", {**IC, "idempotency_key": key, "decision": "approve"})
        code, out = api("POST", f"/incidents/{iid}/actions", {**IC, "idempotency_key": key})
        wait_for("api-1 to be back on v1.1", lambda: set(versions(api).values()) == {"v1.1"}, 120, 2)
        wait_for("the action record", lambda: api("GET", f"/incidents/{iid}")[1]["status"] == "VERIFYING", 60, 1)
        code2, replay = api("POST", f"/incidents/{iid}/actions", {**IC, "idempotency_key": key})
        hist = api("GET", f"/history/{iid}")[1]
        executed = [h for h in hist if h["type"] == "action_executed"]
        step("approved rollback executed by the worker (R5 path)", first_answer=code, deployment=versions(api),
             executed_records=len(executed), simulated=executed[0]["data"]["simulated"],
             note=executed[0]["data"]["note"], replay_http=code2, replayed=replay.get("replayed"),
             replay_records=len([h for h in hist if h["type"] == "action_replayed"]))
        assert len(executed) == 1 and replay.get("replayed") is True

        load.phase = "after rollback"
        code, early = api("POST", f"/incidents/{iid}/verification", {})
        verified = wait_for("verification", lambda: (lambda c, b: b if c == 200 else None)(
            *api("POST", f"/incidents/{iid}/verification", {})), 120, 3)
        step("verification (R6)", early_http=code, early_error=early.get("error") if code != 200 else None,
             early_detail=early.get("detail") if code != 200 else None,
             recovered=verified["recovered"], sli_before=verified["sli_before"], sli_after=verified["sli_after"],
             objective=verified["objective"], hold_seconds=verified["hold_seconds"],
             simulated=verified["simulated"], window=verified["window"])
        assert verified["recovered"] and verified["simulated"] is False
        code, closed = api("POST", f"/incidents/{iid}/closure", {**IC, "note": "release v2 rolled back"})
        final = api("GET", f"/releases/{rel['id']}")[1]
        step("closed by a human", http=code, incident_status=api("GET", f"/incidents/{iid}")[1]["status"],
             release_status=final["status"], release_history=[f"{h['event']}: {h['note']}" for h in final["history"]],
             traffic=dict(load.counts))
        result["passed"] = True
        print("\nPASS: rolling release, gate, self-incident, rollback through R5, verification, closure")
        return 0
    except Exception as exc:  # noqa: BLE001 - report and clean up
        result["passed"], result["error"] = False, f"{type(exc).__name__}: {exc}"
        print(f"\nFAIL: {result['error']}")
        return 1
    finally:
        load.stop_flag = True
        result["finished"] = datetime.now(timezone.utc).isoformat()
        (WORK / "demo-result.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
        print(f"raw results: {(WORK / 'demo-result.json').relative_to(ROOT)}")
        if not a.keep:
            if worker:
                worker.terminate()
            deployer.stop_all()


if __name__ == "__main__":
    sys.exit(main())
