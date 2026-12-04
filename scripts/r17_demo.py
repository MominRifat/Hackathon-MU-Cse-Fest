"""R17 demo through nginx: kill api-1 mid-incident, stop and restart the worker, replay the action.

    docker compose -f deploy/docker-compose.yml up -d --build
    python scripts/r17_demo.py A
"""
import json, sys, time, subprocess, urllib.request, urllib.error
from pathlib import Path
LB = "http://localhost:8080"
COMPOSE = ["docker", "compose", "-f", str(Path(__file__).resolve().parents[1] / "deploy" / "docker-compose.yml")]
def call(m, path, body=None):
    req = urllib.request.Request(LB + path, method=m, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return r.status, r.headers.get("X-Served-By"), json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("X-Served-By"), json.loads(e.read() or b"{}")
IC = {"actor": "imran.k", "role": "incident-commander"}
s, by, inc = call("POST", "/incidents", {"scenario": sys.argv[1] if len(sys.argv) > 1 else "A"}); iid = inc["id"]
print("open", s, by, iid, inc["status"])
print("confirm", call("POST", f"/incidents/{iid}/attribution", {"actor": "nadia.rahman", "role": "sre-oncall", "decision": "confirm"})[:2])
s, by, plan = call("POST", f"/incidents/{iid}/plans", {}); key = plan["plan"]["steps"][0]["idempotency_key"]
print("plan", s, by, key)
print("approve", call("POST", f"/incidents/{iid}/approvals", {**IC, "idempotency_key": key})[:2])
print("--- kill api-1 mid-incident"); subprocess.run(COMPOSE + ["kill", "api-1"], capture_output=True)
t0 = time.time(); served = [call("GET", f"/incidents/{iid}")[:2] for _ in range(6)]
print("reads after kill", served, f"{time.time()-t0:.2f}s")
print("--- stop the worker"); subprocess.run(COMPOSE + ["stop", "worker"], capture_output=True)
s, by, out = call("POST", f"/incidents/{iid}/actions", {**IC, "idempotency_key": key})
print("execute (worker down)", s, by, out.get("queued"), out.get("note"))
time.sleep(35); m = call("GET", "/meta")[2]
print("alert(2)", m["worker_alert"], "outbox", m["outbox"]["depth"], m["outbox"]["oldest_ready_age_seconds"])
print("--- start the worker"); subprocess.run(COMPOSE + ["start", "worker"], capture_output=True); time.sleep(8)
s, by, out = call("POST", f"/incidents/{iid}/actions", {**IC, "idempotency_key": key})
print("replay", s, by, "replayed" if out.get("replayed") else out)
h = call("GET", f"/incidents/{iid}")[2]["history"]
print("history", [x["type"] for x in h if x["type"].startswith("action")])
m = call("GET", "/meta")[2]; print("alert(2) after", m["worker_alert"])
print("--- restart api-1"); subprocess.run(COMPOSE + ["start", "api-1"], capture_output=True); time.sleep(25)  # container start + nginx fail_timeout + DNS re-resolve
print("after restart", [call("GET", "/ready")[1] for _ in range(4)])
