#!/usr/bin/env python3
"""14B on real processes: the live dashboard's data, and the three alerts firing and clearing in Prometheus.

    docker compose -f deploy/observability/docker-compose.yml up -d
    python scripts/observability_demo.py            # about 5 minutes; --keep leaves everything running
    Grafana: http://localhost:3001/d/chabagan-ops

It starts api-1 (:8001), api-2 (:8002) and one worker as local processes, sends user traffic to both, and
then causes each alert's condition for real and removes it again:

  (2) worker stalled        the worker process is killed; later it is started again
  (1) indicator page burn   an incident is opened on scenario A (burn 142x on both windows); it is then
                            attributed, approved, rolled back by the worker and verified
  (3) self-heal revert      the scenario in which a GitOps controller undoes a platform write is replayed;
                            the Git saga then puts the value into Git, where the controller keeps it

For each alert the script records when Prometheus reported it firing and when it stopped, as read from
Prometheus's own API. Raw results with timestamps: data/observability/demo-result.json.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
from release_demo import IC, SRE, Client, Load, call, reset_state, stop_worker, wait_for  # noqa: E402 - the same client-side balancer

WORK = ROOT / "data" / "observability"
SELF_HEAL_SCENARIO = "gitops-flux-slow"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Prom:
    def __init__(self, base: str):
        self.base = base

    def ready(self) -> bool:
        try:
            return call(self.base, "GET", "/api/v1/status/buildinfo", timeout=3)[0] == 200
        except Exception:  # noqa: BLE001 - not reachable
            return False

    def query(self, expr: str) -> list[dict]:
        return call(self.base, "GET", "/api/v1/query?query=" + urllib.parse.quote(expr))[1]["data"]["result"]

    def value(self, expr: str):
        r = self.query(expr)
        return float(r[0]["value"][1]) if r else None

    def alert(self, name: str):
        for a in call(self.base, "GET", "/api/v1/alerts")[1]["data"]["alerts"]:
            if a["labels"].get("alertname") == name and a["state"] == "firing":
                return a
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true", help="leave the instances and the worker running")
    ap.add_argument("--rps", type=float, default=10.0)
    ap.add_argument("--prometheus", default="http://127.0.0.1:9095")
    a = ap.parse_args()
    prom = Prom(a.prometheus)
    if not prom.ready():
        print(f"Prometheus is not reachable at {a.prometheus}. Start it first:\n"
              f"  docker compose -f deploy/observability/docker-compose.yml up -d")
        return 2

    WORK.mkdir(parents=True, exist_ok=True)
    os.environ.update({"CHABAGAN_DB": str(WORK / "demo.db"), "CHABAGAN_DEPLOYER": "local",
                       "CHABAGAN_WORKER": "external", "CHABAGAN_NOTIFY_FILE": str(WORK / "notifications.jsonl"),
                       "CHABAGAN_GITOPS_DIR": str(WORK / "gitops")})
    from chabagan.adapters.release_local import LocalProcessDeployer  # noqa: E402
    from chabagan.bootstrap import load_runtime  # noqa: E402

    r = load_runtime()["release"]
    deployer = LocalProcessDeployer(ROOT / r["state_file"], r["instances"])
    deployer.stop_all()
    stop_worker(WORK)
    reset_state(WORK)
    bases = [deployer.url(i["name"]) for i in r["instances"]]
    api, load = Client(bases), Load(bases, a.rps)
    worker: list = [None]
    result: dict = {"started": now(), "prometheus": a.prometheus, "alerts": [], "steps": []}

    def start_worker() -> None:
        worker[0] = subprocess.Popen([sys.executable, "-m", "chabagan.worker", "--name", "worker-1"], cwd=str(ROOT),
                                     env={**os.environ}, stdout=open(WORK / "worker.log", "ab"),
                                     stderr=subprocess.STDOUT)
        (WORK / "worker.pid").write_text(str(worker[0].pid))

    def step(title: str, **data) -> None:
        print(f"\n== {title}")
        for k, v in data.items():
            print(f"   {k}: {json.dumps(v, default=str)[:260]}")
        result["steps"].append({"step": title, "at": now(), **data})

    def episode(name: str, number: int, cause, recover, cause_note: str, recover_note: str, seconds: int = 180):
        """Cause the condition, wait for Prometheus to fire; remove it, wait for Prometheus to resolve."""
        rec = {"alert": name, "number": number, "condition_caused": cause_note, "caused_at": now()}
        cause()
        fired = wait_for(f"{name} to fire", lambda: prom.alert(name), seconds, 2)
        rec |= {"firing_seen_at": now(), "prometheus_active_at": fired["activeAt"], "labels": fired["labels"],
                "value_when_firing": fired.get("value"), "summary": fired["annotations"].get("summary")}
        print(f"\n== alert ({number}) {name}: FIRING  (active since {fired['activeAt']})")
        rec |= {"recovery": recover_note, "recovery_started_at": now()}
        extra = recover() or {}
        wait_for(f"{name} to clear", lambda: prom.alert(name) is None, seconds, 2)
        rec |= {"cleared_seen_at": now(), **extra}
        print(f"== alert ({number}) {name}: CLEARED (seen {rec['cleared_seen_at']})")
        result["alerts"].append(rec)
        return rec

    try:
        deployer.stop_all()
        print("starting api-1 and api-2 and one worker ...")
        deployer.start_all("v1")
        start_worker()
        load.start()
        wait_for("Prometheus to scrape both instances",
                 lambda: (prom.value('count(up{job="chabagan-api"} == 1)') or 0) >= 2, 90, 2)
        wait_for("a worker heartbeat in Prometheus",
                 lambda: prom.value('max(chabagan_worker_alive{name=~"worker:.*"})') == 1, 60, 2)
        time.sleep(20)  # enough samples for a rate
        wait_for("a quiet start (no alert firing)", lambda: not [
            x for x in call(a.prometheus, "GET", "/api/v1/alerts")[1]["data"]["alerts"] if x["state"] == "firing"],
            120, 2)
        step("baseline (read from Prometheus)",
             targets_up=prom.value('count(up{job="chabagan-api"} == 1)'),
             request_rate_rps=round(prom.value('sum(rate(chabagan_http_requests_total[30s]))') or 0, 2),
             worker_alive=prom.value('max(chabagan_worker_alive{name=~"worker:.*"})'),
             queue_depth=prom.value("max(chabagan_outbox_depth)"),
             alerts_firing=[x["labels"]["alertname"] for x in
                            call(a.prometheus, "GET", "/api/v1/alerts")[1]["data"]["alerts"]])

        # ------------------------------------------------------------ (2) worker stalled
        def kill_worker():
            worker[0].terminate()
            worker[0].wait(timeout=20)

        def restart_worker():
            in_platform = api("GET", "/meta")[1]["worker_alert"]
            start_worker()
            return {"in_platform_while_firing": in_platform}

        episode("ChabaganWorkerStalledOrQueueOld", 2, kill_worker, restart_worker,
                "worker process terminated (no heartbeat)", "worker process started again")

        # ------------------------------------------------------------ (1) indicator page burn
        ids: dict = {}

        def open_incident():
            code, body = api("POST", "/incidents", {"scenario": "A"})
            assert code == 201, body
            ids["incident"] = body["id"] if "id" in body else body["incident"]["id"]

        def remediate():
            iid = ids["incident"]
            api("POST", f"/incidents/{iid}/attribution", {**SRE, "decision": "confirm"})
            plan = api("POST", f"/incidents/{iid}/plans", {})[1]["incident"]["plan"]["steps"][0]
            key = plan["idempotency_key"]
            api("POST", f"/incidents/{iid}/approvals", {**IC, "idempotency_key": key, "decision": "approve"})
            code, out = api("POST", f"/incidents/{iid}/actions", {**IC, "idempotency_key": key})
            assert code in (200, 202), out
            wait_for("the worker to apply the action",
                     lambda: api("GET", f"/incidents/{iid}")[1]["status"] == "VERIFYING", 60, 1)
            ver = wait_for("verification", lambda: (lambda c, b: b if c == 200 else None)(
                *api("POST", f"/incidents/{iid}/verification", {})), 60, 2)
            assert ver["recovered"], ver
            api("POST", f"/incidents/{iid}/closure", {**IC, "note": "pool limit rolled back"})
            return {"incident": iid, "action": plan["action"], "sli_before": ver["sli_before"],
                    "sli_after": ver["sli_after"], "verification_simulated": ver["simulated"]}

        rec = episode("ChabaganIndicatorPageBurn", 1, open_incident, remediate,
                      "incident opened on scenario A: payments-api burn 142x on the 1 h and the 5 min window",
                      "roll_back approved, applied by the worker, verified (cluster simulated)")
        step("per-service numbers after recovery (read from Prometheus)",
             error_ratio=prom.value('max(chabagan_sli_user_visible_error_ratio{service="payments-api"})'),
             burn_1h=prom.value('max(chabagan_sli_burn_rate{service="payments-api",tier="1",window="long"})'),
             budget_remaining=prom.value(
                 'max(chabagan_sli_error_budget_remaining_ratio{service="payments-api"})'),
             excluded={x["metric"]["rule"]: float(x["value"][1]) for x in prom.query(
                 'max by (rule) (chabagan_sli_excluded_observations{service="payments-api"})')},
             actions={f'{x["metric"]["action"]}:{x["metric"]["outcome"]}': float(x["value"][1]) for x in prom.query(
                 'max by (action, outcome) (chabagan_actions_total{action!="none"})')},
             incident=rec["incident"])

        # ------------------------------------------------------------ (3) self-heal reverted a platform action
        def replay_revert():
            code, body = api("POST", f"/meta/alerts/replay/{SELF_HEAL_SCENARIO}", {})
            assert code == 200 and body["self_heal"], body
            ids["revert"] = body["self_heal"][0]

        def git_saga():
            code, v = api("POST", "/sagas", {**SRE, "scenario": SELF_HEAL_SCENARIO})
            assert code == 201, v
            sid = v["saga_id"]

            def done():
                s = api("GET", f"/sagas/{sid}")[1]
                if s["status"] == "waiting" and s["current"] == "approval":
                    api("POST", f"/sagas/{sid}/approval", {**IC, "decision": "approve"})
                    return None
                return s if s["status"] in ("completed", "escalated", "compensated", "refused") else None

            s = wait_for("the Git saga", done, 120, 2)
            assert s["status"] == "completed", s["status"]
            body = api("POST", f"/meta/alerts/replay/{SELF_HEAL_SCENARIO}", {})[1]
            return {"saga": sid, "saga_status": s["status"], "in_platform_record": body["self_heal"][0],
                    "controller_event_at_scenario_time": ids["revert"]["fired"]}

        episode("ChabaganSelfHealRevertedPlatformAction", 3, replay_revert, git_saga,
                f"scenario {SELF_HEAL_SCENARIO} replayed: a controller event restores a value the platform set",
                "Git saga completed: the value is in Git and held for one controller interval (simulated cluster)")

        time.sleep(10)
        step("platform's own traffic (read from Prometheus)",
             request_rate_rps=round(prom.value('sum(rate(chabagan_http_requests_total[1m]))') or 0, 2),
             p95_seconds_histogram=prom.value(
                 'histogram_quantile(0.95, sum by (le) (rate(chabagan_http_request_duration_seconds_bucket[1m])))'),
             own_error_ratio_5m=prom.value('max(slo:error_ratio{service="chabagan-api",range="5m"})'),
             own_excluded={x["metric"]["rule"]: float(x["value"][1]) for x in prom.query(
                 'sum by (rule) (chabagan_sli_excluded_total)')},
             alerts_firing=[x["labels"]["alertname"] for x in
                            call(a.prometheus, "GET", "/api/v1/alerts")[1]["data"]["alerts"]],
             client_side=dict(load.counts))
        result["passed"] = True
        print("\nPASS: three alerts fired and cleared in Prometheus; dashboard data present")
        return 0
    except Exception as exc:  # noqa: BLE001 - report and clean up
        result["passed"], result["error"] = False, f"{type(exc).__name__}: {exc}"
        print(f"\nFAIL: {result['error']}")
        return 1
    finally:
        load.stop_flag = True
        result["finished"] = now()
        (WORK / "demo-result.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
        print(f"raw results: {(WORK / 'demo-result.json').relative_to(ROOT)}")
        if not a.keep:
            if worker[0]:
                worker[0].terminate()
            deployer.stop_all()


if __name__ == "__main__":
    sys.exit(main())
