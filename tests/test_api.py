"""HTTP adapter: the workflow and the Section 12 error contract over the wire."""
from conftest import FIXTURES
from fastapi.testclient import TestClient

from chabagan.adapters.api.app import create_app
from chabagan.adapters.clock import ManualClock
from chabagan.bootstrap import build

SRE = {"actor": "nadia.rahman", "role": "sre-oncall"}
IC = {"actor": "imran.k", "role": "incident-commander"}


def client(tmp_path, scenario="A"):
    probe = build(db_path=":memory:", corrected=False, fixtures=FIXTURES)
    start = probe.scenarios.load(scenario).context.decision_time
    platform = build(db_path=str(tmp_path / "api.db"), corrected=False, fixtures=FIXTURES, clock=ManualClock(start))
    return TestClient(create_app(platform)), platform


def assert_error(res, status, code):
    assert res.status_code == status, res.text
    body = res.json()
    assert body["error"] == code and body["message"] and "detail" in body
    return body


def test_full_workflow_over_http(tmp_path):
    c, _ = client(tmp_path)
    assert c.get("/health").json()["platform"] == "up"
    inc = c.post("/incidents", json={"scenario": "A"}).json()
    iid = inc["id"]
    assert inc["status"] == "ATTRIBUTED" and inc["attribution"]["change_event"] == "a41f9c2"

    # worked example body (Section 12): a claim that matches the recorded change
    ok = c.post(f"/incidents/{iid}/attribution", json={
        **SRE, "object_kind": "DestinationRule", "object_name": "ledger-service",
        "field": "trafficPolicy.connectionPool.tcp.maxConnections", "previous_value": "200",
        "current_value": "20", "change_event": "a41f9c2", "ruled_out": ["pod failure: all replicas ready"]})
    assert ok.status_code == 200 and ok.json()["attribution_confirmed"]

    plan = c.post(f"/incidents/{iid}/plans", json={}).json()["plan"]
    key = plan["steps"][0]["idempotency_key"]

    # worked example (Section 12): unapproved rollback by the agent on a recent human change
    body = assert_error(c.post(f"/incidents/{iid}/actions", json={
        "plan_id": plan["plan_id"], "action": "roll_back", "target": "DestinationRule/ledger-service",
        "actor": "auto-agent", "idempotency_key": key}), 409, "RECENT_HUMAN_CHANGE")
    assert body["state"] == "AWAITING_APPROVAL" and "farhana" in body["detail"]

    approve = {**IC, "idempotency_key": key, "decision": "approve"}
    assert c.post(f"/incidents/{iid}/approvals", json=approve).status_code == 200
    first = c.post(f"/incidents/{iid}/actions", json={**IC, "idempotency_key": key})
    again = c.post(f"/incidents/{iid}/actions", json={**IC, "idempotency_key": key})
    assert first.status_code == again.status_code == 200 and again.json()["replayed"] is True

    assert_error(c.post(f"/incidents/{iid}/closure", json=IC), 409, "VERIFICATION_REQUIRED")
    assert c.post(f"/incidents/{iid}/verification", json={}).json()["recovered"] is True
    closed = c.post(f"/incidents/{iid}/closure", json=IC).json()
    assert closed["budget_consumed"] > 0
    hist = c.get(f"/history/{iid}").json()
    assert "action_replayed" in [h["type"] for h in hist]
    assert c.get(f"/history/{key}").json()[0]["incident"] == iid


def test_error_contract(tmp_path):
    c, _ = client(tmp_path)
    assert_error(c.get("/incidents/INC-404"), 404, "NOT_FOUND")
    assert_error(c.post("/incidents", json={}), 422, "INVALID_INPUT")
    assert_error(c.post("/incidents", json={"scenario": "nope"}), 404, "NOT_FOUND")
    iid = c.post("/incidents", json={"scenario": "A"}).json()["id"]
    assert_error(c.post(f"/incidents/{iid}/plans", json={}), 409, "APPROVAL_REQUIRED")
    assert_error(c.post(f"/incidents/{iid}/attribution", json={**SRE, "change_event": "a41f9c2",
                                                               "current_value": "999"}), 422, "INVALID_INPUT")
    assert_error(c.post(f"/incidents/{iid}/attribution", json={"actor": "chabagan-agent", "role": "sre-oncall"}),
                 403, "FORBIDDEN")
    assert_error(c.post(f"/incidents/{iid}/verification", json={}), 409, "INVALID_TRANSITION")
    assert_error(c.patch(f"/incidents/{iid}", json={**SRE, "severity": "SEV-9", "reason": "x"}), 422,
                 "INVALID_INPUT")


def test_status_and_history_survive_restart(tmp_path):
    c, platform = client(tmp_path)
    iid = c.post("/incidents", json={"scenario": "H"}).json()["id"]
    platform.store.close()
    c2, _ = client(tmp_path)
    assert c2.get(f"/incidents/{iid}").json()["status"] == "ATTRIBUTED"
    assert c2.get("/health").json()["incidents"] == 1


def test_reference_endpoints(tmp_path):
    c, _ = client(tmp_path)
    assert {s["id"] for s in c.get("/scenarios").json()} >= set("ABCDEFGH")
    assert any(s["edge_path"] for s in c.get("/services").json())
    assert len(c.get("/slo").json()["burn_rate_ladder"]) == 4
    obs = c.get("/observations", params={"scenario": "A", "limit": 3}).json()
    assert obs["request_observations"]["count"] == 30000 and len(obs["request_observations"]["sample"]) == 3
    revs = c.get("/revisions", params={"scenario": "A"}).json()
    assert {r["commit"] for r in revs} >= {"a41f9c2"}
    assert_error(c.get("/revisions", params={"scenario": "A", "repository": "nope"}), 404, "NOT_FOUND")
    assert c.get("/").status_code == 200


def test_agent_control_and_trajectory_over_http(tmp_path):
    c, _ = client(tmp_path)
    iid = c.post("/incidents", json={"scenario": "A"}).json()["id"]
    c.post(f"/incidents/{iid}/attribution", json=SRE)
    r = c.post(f"/incidents/{iid}/agent/run", json={"reasoner": "fault"}).json()
    assert r["stopped"] == "budget" and r["status"] == "ESCALATED"
    t = c.get(f"/incidents/{iid}/trajectory").json()
    assert t["runs"][0]["summary"]["stopped"] == "budget" and len(t["runs"][0]["steps"]) == len(r["trajectory"])
    assert_error(c.post("/control/kill-switch", json={"actor": "chabagan-agent", "role": "platform", "on": True,
                                                      "reason": "x"}), 403, "FORBIDDEN")
    assert c.post("/control/kill-switch", json={**IC, "on": True, "reason": "drill"}).json()["kill_switch"] is True
    assert c.post("/control/autonomy", json={**IC, "action": "roll_back", "level": "L3",
                                             "reason": "drill"}).json()["autonomy"]["roll_back"] == "L3"
    assert_error(c.post("/control/autonomy", json={**IC, "action": "kubectl_delete", "level": "L3",
                                                   "reason": "x"}), 404, "NOT_FOUND")
    assert_error(c.post(f"/incidents/{iid}/agent/run", json={"reasoner": "shell"}), 422, "INVALID_INPUT")


def test_part2_endpoints_and_port_swap(tmp_path):
    c, _ = client(tmp_path)
    ids = {s["id"] for s in c.get("/advanced/scenarios").json()}
    assert set("IJKLMNOPQ") <= ids and "http2" in ids
    r = c.get("/advanced/Q/analysis").json()
    assert [s["stage"] for s in r["stages"]] == ["collect", "observe", "correlate", "attribute", "decide", "verify"]
    assert r["attribute"]["flagged_inputs"] and r["adapters"]["metrics"] == "fixture"
    assert "SLOBurn_" in c.get("/slo/export", params={"format": "prometheus"}).text
    assert "openslo/v1" in c.get("/slo/export", params={"format": "openslo"}).text
    assert_error(c.get("/advanced/Z/analysis"), 404, "NOT_FOUND")
    assert_error(c.post("/telemetry/adapters", json={"port": "metrics", "adapter": "influx"}), 422, "INVALID_INPUT")
    switched = c.post("/telemetry/adapters", json={"port": "traces", "adapter": "tempo"}).json()
    assert switched["ports"]["traces"] == "tempo"
    patched = c.patch("/config/adapters", json={"port": "logs", "adapter": "loki"}).json()
    assert patched["ports"]["logs"] == "loki"


def test_platform_health_and_config_endpoints(tmp_path):
    c, _ = client(tmp_path)
    c.get("/scenarios")
    res = c.get("/platform")
    assert res.status_code == 200
    body = res.json()
    assert {"outbox", "actions", "http", "alerts", "api_instances", "workers", "pipeline"} <= set(body)
    assert body["http"]["store_healthy"] is True
    assert body["http"]["total"] >= 1
    assert any(a["alert"] == "WorkerHeartbeatStale" for a in body["alerts"])
    assert body["instance"] in body["api_instances"]
    assert "autonomy" in c.get("/config/autonomy").json()
    assert "ports" in c.get("/config/adapters").json()


def test_phase1_reopen_fresh_approval_and_new_key(tmp_path):
    c, _ = client(tmp_path)
    iid = c.post("/incidents", json={"scenario": "A"}).json()["id"]
    c.post(f"/incidents/{iid}/attribution", json=SRE)
    p1 = c.post(f"/incidents/{iid}/plans", json={}).json()["plan"]
    k1 = p1["steps"][0]["idempotency_key"]
    assert p1["outcome"] == "await_approval"
    c.post(f"/incidents/{iid}/approvals", json={**IC, "idempotency_key": k1})
    exec1 = c.post(f"/incidents/{iid}/actions", json={**IC, "idempotency_key": k1}).json()
    assert not exec1.get("replayed") and exec1["applied"] is True
    assert c.post(f"/incidents/{iid}/verification", json={}).json()["recovered"] is True
    assert c.post(f"/incidents/{iid}/closure", json=IC).status_code == 200
    assert c.get(f"/incidents/{iid}").json()["status"] == "RESOLVED"

    reopened = c.post(f"/incidents/{iid}/reopen", json={**SRE, "reason": "regression returned"}).json()
    assert reopened["status"] == "ATTRIBUTED" and len(reopened["previous_closures"]) == 1
    c.post(f"/incidents/{iid}/attribution", json=SRE)
    p2_res = c.post(f"/incidents/{iid}/plans", json={}).json()
    p2 = p2_res["plan"]
    k2 = p2["steps"][0]["idempotency_key"]
    assert p2["outcome"] == "await_approval" and k2 != k1 and p2_res["incident"]["status"] == "AWAITING_APPROVAL"
    c.post(f"/incidents/{iid}/approvals", json={**IC, "idempotency_key": k2})
    exec2 = c.post(f"/incidents/{iid}/actions", json={**IC, "idempotency_key": k2}).json()
    assert not exec2.get("replayed") and exec2["idempotency_key"] == k2
    assert c.post(f"/incidents/{iid}/verification", json={}).json()["recovered"] is True
    assert c.post(f"/incidents/{iid}/closure", json=IC).status_code == 200
    assert c.get(f"/incidents/{iid}").json()["status"] == "RESOLVED"


def test_phase1_expired_approval_and_worker_tick(tmp_path):
    c, platform = client(tmp_path)
    iid = c.post("/incidents", json={"scenario": "A"}).json()["id"]
    c.post(f"/incidents/{iid}/attribution", json=SRE)
    plan = c.post(f"/incidents/{iid}/plans", json={}).json()["plan"]
    key = plan["steps"][0]["idempotency_key"]
    # Advance clock past approval timeout (15 minutes default)
    platform.clock.advance(minutes=60)
    assert_error(c.post(f"/incidents/{iid}/approvals", json={**IC, "idempotency_key": key}), 409, "APPROVAL_EXPIRED")
    assert c.get(f"/incidents/{iid}").json()["status"] == "ESCALATED"

    # Worker meta_tick also expires pending approvals
    iid2 = c.post("/incidents", json={"scenario": "A"}).json()["id"]
    c.post(f"/incidents/{iid2}/attribution", json=SRE)
    c.post(f"/incidents/{iid2}/plans", json={})
    platform.clock.advance(minutes=60)
    platform.meta_tick()
    assert c.get(f"/incidents/{iid2}").json()["status"] == "ESCALATED"


def test_phase1_history_lookup_and_kill_switch_retry_and_human_decline(tmp_path):
    c, _ = client(tmp_path)
    # 1.3: toggling kill switch writes CONTROL stream; /history/{key} must skip CONTROL
    c.post("/control/kill-switch", json={**IC, "on": True, "reason": "drill"})
    iid = c.post("/incidents", json={"scenario": "A"}).json()["id"]
    c.post(f"/incidents/{iid}/attribution", json=SRE)
    # 1.4: plan under kill switch escalates, but refusal is NOT permanent
    p_ks = c.post(f"/incidents/{iid}/plans", json={}).json()["plan"]
    assert p_ks["outcome"] == "escalate"
    key = p_ks["steps"][0]["idempotency_key"]
    assert c.get(f"/history/{key}").json()[0]["incident"] == iid

    # Resume and turn kill switch off -> same key is retried on next plan!
    c.post("/control/kill-switch", json={**IC, "on": False, "reason": "drill over"})
    p_ok = c.post(f"/incidents/{iid}/resume", json={**SRE, "note": "retry after kill switch off"}).json()
    assert p_ok["outcome"] == "await_approval" and key in [s["idempotency_key"] for s in p_ok["steps"]]

    # 1.5: decline attribution + PATCH status=NEEDS_REVIEW
    iid2 = c.post("/incidents", json={"scenario": "A"}).json()["id"]
    assert_error(c.post(f"/incidents/{iid2}/attribution", json={**SRE, "decision": "decline", "note": ""}),
                 422, "INVALID_INPUT")
    dec = c.post(f"/incidents/{iid2}/attribution",
                 json={**SRE, "decision": "decline", "note": "metrics/logs do not match"}).json()
    assert dec["status"] == "NEEDS_REVIEW" and not dec["attribution_confirmed"]

    iid3 = c.post("/incidents", json={"scenario": "A"}).json()["id"]
    patched = c.patch(f"/incidents/{iid3}",
                      json={**SRE, "status": "NEEDS_REVIEW", "reason": "needs human check"}).json()
    assert patched["status"] == "NEEDS_REVIEW"
