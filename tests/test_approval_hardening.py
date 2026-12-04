"""An approval is an explicit, timely decision on one exact request.

A malformed decision is not an approval, a late answer is refused where it arrives (not by a periodic sweep),
an approval does not stay usable for ever, and an idempotency key cannot be reused for a different request.
"""
from conftest import FIXTURES
from fastapi.testclient import TestClient

from chabagan.adapters.api.app import create_app
from chabagan.adapters.clock import ManualClock
from chabagan.bootstrap import build

SRE = {"actor": "nadia.rahman", "role": "sre-oncall"}
IC = {"actor": "imran.k", "role": "incident-commander"}


def awaiting(tmp_path):
    probe = build(db_path=":memory:", corrected=False, fixtures=FIXTURES)
    start = probe.scenarios.load("A").context.decision_time
    platform = build(db_path=str(tmp_path / "api.db"), corrected=False, fixtures=FIXTURES, clock=ManualClock(start))
    c = TestClient(create_app(platform, operators={}))
    iid = c.post("/incidents", json={"scenario": "A"}).json()["id"]
    c.post(f"/incidents/{iid}/attribution", json=SRE)
    key = c.post(f"/incidents/{iid}/plans", json={}).json()["plan"]["steps"][0]["idempotency_key"]
    assert c.get(f"/incidents/{iid}").json()["status"] == "AWAITING_APPROVAL"
    return c, platform, iid, key


def status(c, iid):
    return c.get(f"/incidents/{iid}").json()["status"]


def test_a_malformed_decision_is_not_an_approval(tmp_path):
    c, _, iid, key = awaiting(tmp_path)
    base = {**SRE, "idempotency_key": key}
    for body in ({**base, "decision": None}, {**base, "decision": ""}, {**base, "decision": False},
                 {**base, "decision": "yes"}, {**base, "decision": "approve", "acknowledged": False}):
        res = c.post(f"/incidents/{iid}/approvals", json=body)
        assert res.status_code == 422 and res.json()["error"] == "INVALID_INPUT", body
        assert status(c, iid) == "AWAITING_APPROVAL"
    assert c.post(f"/incidents/{iid}/approvals", json={**base, "decision": "approve", "acknowledged": True}
                  ).status_code == 200
    assert status(c, iid) == "EXECUTING"


def test_a_late_approval_is_refused_where_it_arrives(tmp_path):
    c, platform, iid, key = awaiting(tmp_path)
    platform.clock.advance(minutes=11)  # the window is 10 minutes; nobody has called the expiry sweep
    res = c.post(f"/incidents/{iid}/approvals", json={**SRE, "idempotency_key": key, "decision": "approve"})
    assert res.status_code == 409 and res.json()["error"] == "APPROVAL_EXPIRED"
    assert status(c, iid) == "ESCALATED"
    assert c.post(f"/incidents/{iid}/actions", json={**SRE, "idempotency_key": key}).status_code == 409
    assert c.get(f"/incidents/{iid}").json()["executed"] == []


def test_an_approval_does_not_stay_usable(tmp_path):
    c, platform, iid, key = awaiting(tmp_path)
    assert c.post(f"/incidents/{iid}/approvals", json={**SRE, "idempotency_key": key, "decision": "approve"}
                  ).status_code == 200
    platform.clock.advance(hours=6)
    res = c.post(f"/incidents/{iid}/actions", json={**SRE, "idempotency_key": key})
    assert res.status_code == 409 and res.json()["error"] == "APPROVAL_EXPIRED"
    assert status(c, iid) == "ESCALATED" and c.get(f"/incidents/{iid}").json()["executed"] == []


def test_a_key_reused_for_a_different_request_is_a_conflict(tmp_path):
    c, _, iid, key = awaiting(tmp_path)
    c.post(f"/incidents/{iid}/approvals", json={**SRE, "idempotency_key": key, "decision": "approve"})
    wrong = {**SRE, "idempotency_key": key, "target": "Something/else", "action": "restart_workload"}
    res = c.post(f"/incidents/{iid}/actions", json=wrong)  # before anything ran
    assert res.status_code == 409 and res.json()["error"] == "IDEMPOTENCY_CONFLICT"
    assert c.get(f"/incidents/{iid}").json()["executed"] == []

    first = c.post(f"/incidents/{iid}/actions", json={**SRE, "idempotency_key": key})
    assert first.status_code == 200 and not first.json().get("replayed")
    same = c.post(f"/incidents/{iid}/actions", json={**SRE, "idempotency_key": key, "action": first.json()["action"],
                                                     "target": first.json()["target"]})
    assert same.status_code == 200 and same.json()["replayed"] is True  # the same request is still a replay
    for body in (wrong, {**IC, "idempotency_key": key}):  # changed payload, or the same key as someone else
        res = c.post(f"/incidents/{iid}/actions", json=body)
        assert res.status_code == 409 and res.json()["error"] == "IDEMPOTENCY_CONFLICT", body
    assert len(c.get(f"/incidents/{iid}").json()["executed"]) == 1
