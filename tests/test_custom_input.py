"""An operator's own data goes through the same path as a fixture: nothing about the outcome is pre-written.

Each test states facts (or sends a document) and checks that what the platform reports follows from them.
"""
from datetime import datetime, timezone

from conftest import FIXTURES
from fastapi.testclient import TestClient

from chabagan.adapters.api.app import create_app
from chabagan.adapters.clock import ManualClock
from chabagan.bootstrap import build

SRE = {"actor": "nadia.rahman", "role": "sre-oncall"}
NOW = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
CHANGE = {"object_kind": "DestinationRule", "object_name": "ledger-service",
          "field": "trafficPolicy.connectionPool.tcp.maxConnections", "previous_value": "200",
          "current_value": "20", "author": "rifat@example.com", "minutes_ago": 3, "commit_sha": "abc1234",
          "message": "lower the cap"}


def client(tmp_path):
    platform = build(db_path=str(tmp_path / "api.db"), corrected=False, fixtures=FIXTURES, clock=ManualClock(NOW))
    return TestClient(create_app(platform, operators={})), platform


def open_from(c, **summary):
    r = c.post("/scenarios/custom", json={"summary": summary, "actor": "nadia.rahman"})
    assert r.status_code == 201, r.text
    inc = c.post("/incidents", json={"scenario": r.json()["id"]})
    assert inc.status_code == 201, inc.text
    return r.json(), inc.json()


def held(step, verdict=None):
    return {g["guard"] for g in step["guards"] if (g["verdict"] == verdict if verdict else g["verdict"] != "pass")}


def test_stated_numbers_are_the_numbers_the_platform_reports(tmp_path):
    c, _ = client(tmp_path)
    sc, inc = open_from(c, title="pool", total_requests=48000, failed_requests=3600, failure="pool_overflow",
                        change=CHANGE)
    assert sc["id"] == "CUSTOM-001" and sc["counts"]["request_observations"] == 48000
    ind = inc["indicator"]
    assert ind["requests_path"]["raw"] == [3600, 48000] and ind["metrics_path"]["raw"] == [3600, 48000]
    assert ind["paths_agree"] and ind["burn"]["pages"]
    assert inc["scenario"] == "CUSTOM-001" and inc["status"] == "ATTRIBUTED"
    a = inc["attribution"]
    assert (a["object"], a["previous_value"], a["current_value"], a["change_event"]) == (
        "DestinationRule/ledger-service", "200", "20", "abc1234")


def test_the_same_change_with_few_failures_does_not_page(tmp_path):
    c, _ = client(tmp_path)
    _, loud = open_from(c, total_requests=50000, failed_requests=5000, failure="pool_overflow", change=CHANGE)
    _, quiet = open_from(c, total_requests=50000, failed_requests=10, failure="pool_overflow", change=CHANGE)
    assert loud["severity"] == "SEV-1" and loud["indicator"]["burn"]["pages"]
    assert quiet["severity"] != "SEV-1" and not quiet["indicator"]["burn"]["pages"]


def test_a_recent_human_change_is_held_and_then_recovers(tmp_path):
    c, _ = client(tmp_path)
    _, inc = open_from(c, total_requests=30000, failed_requests=3000, failure="pool_overflow", change=CHANGE)
    iid = inc["id"]
    c.post(f"/incidents/{iid}/attribution", json=SRE)
    step = c.post(f"/incidents/{iid}/plans", json={}).json()["plan"]["steps"][0]
    assert step["action"] == "roll_back" and step["to_value"] == "200" and step["verdict"] == "needs_approval"
    assert "human-recency" in held(step)
    key = step["idempotency_key"]
    approve = {**SRE, "idempotency_key": key, "decision": "approve"}
    assert c.post(f"/incidents/{iid}/approvals", json=approve).status_code == 200
    assert c.post(f"/incidents/{iid}/actions", json={**SRE, "idempotency_key": key}).status_code == 200
    assert c.post(f"/incidents/{iid}/verification", json={}).json()["recovered"] is True
    assert c.post(f"/incidents/{iid}/closure", json=SRE).status_code == 200
    assert c.get(f"/incidents/{iid}").json()["status"] == "RESOLVED"


def test_what_the_operator_states_changes_what_the_platform_does(tmp_path):
    c, _ = client(tmp_path)
    base = dict(total_requests=30000, failed_requests=3000, failure="pool_overflow")
    # a self-healing controller on the repository: the direct write is refused, not merely held
    _, inc = open_from(c, **base, change=CHANGE, self_heal=True)
    c.post(f"/incidents/{inc['id']}/attribution", json=SRE)
    step = c.post(f"/incidents/{inc['id']}/plans", json={}).json()["plan"]["steps"][0]
    assert step["verdict"] == "refuse" and "self-heal-ownership" in held(step, "refuse")
    # an emergency commit message is recognised from the message, not from a flag
    _, inc = open_from(c, **base, change={**CHANGE, "message": "EMERGENCY-77 cap the pool"})
    c.post(f"/incidents/{inc['id']}/attribution", json=SRE)
    step = c.post(f"/incidents/{inc['id']}/plans", json={}).json()["plan"]["steps"][0]
    assert "emergency" in held(step)
    # a limit that was raised cannot explain an overflow; no change at all is not attributed either
    _, raised = open_from(c, **base, change={**CHANGE, "previous_value": "20", "current_value": "200"})
    _, none = open_from(c, **base)
    assert raised["status"] == none["status"] == "NEEDS_REVIEW"
    assert raised["attribution"]["status"] == "declined"


def test_other_failure_modes(tmp_path):
    c, _ = client(tmp_path)
    _, shed = open_from(c, total_requests=30000, failed_requests=9000, other_failed=100, failure="rate_limited")
    assert shed["indicator"]["requests_path"]["user_visible"] == [100, 21000]  # 429s are excluded, and shown
    assert shed["indicator"]["metrics_path"]["user_visible"] == [100, 21000]
    _, pod = open_from(c, total_requests=30000, failed_requests=12, failure="pod_crash", pod="payments-api-x1")
    assert pod["attribution"]["workload"] == "payments-api-x1" and pod["severity"] == "SEV-2"
    _, retry = open_from(c, total_requests=30000, failed_requests=1200, failure="retries", retry_attempts=2)
    assert retry["indicator"]["requests_path"]["raw"] == [3600, 32400]
    assert retry["indicator"]["requests_path"]["user_visible"] == [1200, 30000]
    _, unknown = open_from(c, total_requests=30000, failed_requests=900, failure="unknown")
    assert unknown["attribution"]["status"] == "declined" and unknown["status"] == "NEEDS_REVIEW"


def test_a_full_document_is_accepted_and_a_broken_one_is_refused(tmp_path):
    c, _ = client(tmp_path)
    doc = c.get("/scenarios/custom/template").json()["data"]
    r = c.post("/scenarios/custom", json={"data": doc, "title": "my upload"})
    assert r.status_code == 201 and r.json()["title"] == "my upload"
    inc = c.post("/incidents", json={"scenario": r.json()["id"]}).json()
    assert inc["indicator"]["requests_path"]["raw"] == [4, 20] and inc["attribution"]["change_event"] == "abc1234"
    # edit the document: the reading follows the document
    doc["request_observations"]["rows"] = [[0, "/x", "payments-api", "success", 1, False, False, 5]] * 9 + [
        [1, "/x", "payments-api", "error", 1, False, False, 5]]
    inc = c.post("/incidents", json={"scenario": c.post("/scenarios/custom", json={"data": doc}).json()["id"]}).json()
    assert inc["indicator"]["requests_path"]["raw"] == [1, 10]

    for bad in ({"data": {"window": {}}}, {"data": {**doc, "window": {"start": "yesterday", "end": "today"}}},
                {"data": {**doc, "request_observations": {"columns": [], "rows": []}}}, {},
                {"data": doc, "summary": {"total_requests": 1, "failed_requests": 0}},
                {"summary": {"total_requests": 10, "failed_requests": 11}},
                {"summary": {"total_requests": 10, "failed_requests": 1, "failure": "magic"}},
                {"summary": {"total_requests": 10, "failed_requests": 1, "failure": "pod_crash"}}):
        res = c.post("/scenarios/custom", json=bad)
        assert res.status_code == 422 and res.json()["error"] == "INVALID_INPUT", res.text
    assert len(c.get("/scenarios/custom").json()) == 2  # nothing was stored for a refused input


def test_custom_data_survives_a_restart_and_does_not_join_the_fixtures(tmp_path):
    c, platform = client(tmp_path)
    sc, inc = open_from(c, title="kept", total_requests=1000, failed_requests=100, failure="no_healthy_upstream")
    platform.store.close()
    c2, _ = client(tmp_path)
    assert c2.get(f"/incidents/{inc['id']}").json()["indicator"]["requests_path"]["raw"] == [100, 1000]
    assert [s["title"] for s in c2.get("/scenarios/custom").json()] == ["kept"]
    assert {s["id"] for s in c2.get("/scenarios").json()} == set("ABCDEFGH")
    assert c2.get("/observations", params={"scenario": sc["id"], "limit": 2}).json()["request_observations"][
        "count"] == 1000
    for missing in ("CUSTOM-999", "CUSTOM-../../api", "CUSTOM-"):
        assert c2.post("/incidents", json={"scenario": missing}).status_code == 404


def test_custom_omit_signals_declines_attribution(tmp_path):
    c, _ = client(tmp_path)
    base_summary = {
        "title": "Pool cap with missing trace",
        "total_requests": 10000,
        "failed_requests": 1200,
        "failure": "pool_overflow",
        "upstream": "ledger-service",
        "change": {
            "object_kind": "DestinationRule",
            "object_name": "ledger-service",
            "field": "trafficPolicy.connectionPool.tcp.maxConnections",
            "previous_value": "200",
            "current_value": "20",
        },
    }
    sc_no_trace = c.post("/scenarios/custom", json={"summary": {**base_summary, "omit_traces": True}}).json()
    inc1 = c.post("/incidents", json={"scenario": sc_no_trace["id"]}).json()
    assert inc1["status"] == "NEEDS_REVIEW"
    assert inc1["attribution"]["status"] == "declined"
    assert inc1["attribution"]["evidence"]["spans"] == []

    sc_no_log = c.post("/scenarios/custom", json={"summary": {**base_summary, "omit_logs": True}}).json()
    inc2 = c.post("/incidents", json={"scenario": sc_no_log["id"]}).json()
    assert inc2["status"] == "NEEDS_REVIEW"
    assert inc2["attribution"]["status"] == "declined"
    assert inc2["attribution"]["evidence"]["logs"] == []


def test_every_request_excluded_opens_without_a_burn_rate(tmp_path):
    """All traffic on an excluded subset: zero user-visible requests, so the burn rate is undefined, not a crash."""
    c, _ = client(tmp_path)
    for failure in ("canary", "rate_limited"):
        _, inc = open_from(c, total_requests=3000, failed_requests=3000, failure=failure)
        ind = inc["indicator"]
        assert ind["requests_path"]["raw"] == [3000, 3000] and ind["requests_path"]["user_visible"] == [0, 0]
        assert not ind["burn"]["pages"] and inc["severity"] == "SEV-2"
        assert c.get(f"/incidents/{inc['id']}/pir").status_code == 200
