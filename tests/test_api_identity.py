"""Operator tokens (optional): when configured, the role comes from the token, not from the request body."""
import pytest
from conftest import FIXTURES
from fastapi.testclient import TestClient

from chabagan.adapters.api.app import create_app
from chabagan.adapters.api.auth import parse_operators
from chabagan.adapters.clock import ManualClock
from chabagan.bootstrap import build

SRE_TOKEN, IC_TOKEN = "sre-token-0123456789", "ic-token-0123456789ab"
OPERATORS = {SRE_TOKEN: ("nadia.rahman", "sre-oncall"), IC_TOKEN: ("imran.k", "incident-commander")}


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def client(tmp_path, operators, local_only=False):
    probe = build(db_path=":memory:", corrected=False, fixtures=FIXTURES)
    start = probe.scenarios.load("A").context.decision_time
    platform = build(db_path=str(tmp_path / "api.db"), corrected=False, fixtures=FIXTURES, clock=ManualClock(start))
    return TestClient(create_app(platform, operators=operators, local_only=local_only)), platform


def test_demo_mode_is_unchanged_and_says_so(tmp_path):
    c, _ = client(tmp_path, {})
    ident = c.get("/identity").json()
    assert ident["required"] is False and "not verified" in ident["note"]
    assert c.post("/incidents", json={"scenario": "A"}).status_code == 201


def test_a_write_without_a_valid_token_is_refused(tmp_path):
    c, platform = client(tmp_path, OPERATORS)
    for headers in ({}, bearer("not-a-real-token-000000"), {"Authorization": "Basic abc"}):
        res = c.post("/incidents", json={"scenario": "A"}, headers=headers)
        assert res.status_code == 401 and res.json()["error"] == "UNAUTHENTICATED" and "detail" in res.json()
    assert platform.service.incident_ids() == []


def test_reads_need_a_token_too_except_the_public_few(tmp_path):
    c, _ = client(tmp_path, OPERATORS)
    iid = c.post("/incidents", json={"scenario": "A"}, headers=bearer(SRE_TOKEN)).json()["id"]
    private = ("/incidents", f"/incidents/{iid}", f"/history/{iid}", "/observations?scenario=A", "/control",
               "/outbox", "/meta", "/learn/feedback", "/slo", "/scenarios", f"/incidents/{iid}/pir")
    for path in private:
        res = c.get(path)
        assert res.status_code == 401 and res.json()["error"] == "UNAUTHENTICATED", path
        assert iid not in res.text
        assert c.get(path, headers=bearer("not-a-real-token-000000")).status_code == 401, path
        assert c.get(path, headers=bearer(SRE_TOKEN)).status_code == 200, path
    for path in ("/", "/health", "/ready", "/metrics", "/identity", "/openapi.json"):
        assert c.get(path).status_code == 200, path


def test_demo_mode_can_be_narrowed_to_this_machine(tmp_path):
    """Local only: an unverified role is believed only from loopback. The test client is not loopback."""
    c, platform = client(tmp_path, {}, local_only=True)
    spoof = {"actor": "anyone", "role": "incident-commander", "on": True, "reason": "spoof"}
    res = c.post("/control/kill-switch", json=spoof)
    assert res.status_code == 401 and res.json()["error"] == "UNAUTHENTICATED"
    assert c.post("/incidents", json={"scenario": "A"}).status_code == 401
    assert c.get("/incidents").status_code == 401
    assert platform.service.incident_ids() == [] and platform.service.control()["kill_switch"] is False
    assert c.get("/health").status_code == 200 and "only from this machine" in c.get("/identity").json()["note"]

    local = TestClient(create_app(platform, operators={}, local_only=True), client=("127.0.0.1", 50000))
    assert local.post("/incidents", json={"scenario": "A"}).status_code == 201


def test_a_claimed_role_that_is_not_the_tokens_role_is_refused(tmp_path):
    c, platform = client(tmp_path, OPERATORS)
    assert c.post("/control/kill-switch", headers=bearer(SRE_TOKEN), json={
        "actor": "nadia.rahman", "role": "incident-commander", "on": True, "reason": "spoof"}).status_code == 403
    assert c.post("/control/kill-switch", headers=bearer(SRE_TOKEN), json={
        "actor": "imran.k", "role": "sre-oncall", "on": True, "reason": "spoof"}).status_code == 403
    assert c.get("/control", headers=bearer(SRE_TOKEN)).json()["kill_switch"] is False


def test_identity_is_taken_from_the_token(tmp_path):
    c, _ = client(tmp_path, OPERATORS)
    assert c.get("/identity", headers=bearer(IC_TOKEN)).json() == {
        "required": True, "authenticated": True, "actor": "imran.k", "role": "incident-commander",
        "note": "role comes from the token"}
    assert c.get("/identity").json()["authenticated"] is False
    # no actor or role in the body: the token supplies both, and the audit trail records them
    res = c.post("/control/kill-switch", headers=bearer(IC_TOKEN), json={"on": True, "reason": "drill"})
    assert res.status_code == 200, res.text
    control = c.get("/control", headers=bearer(IC_TOKEN)).json()
    last = control["changes"][-1]
    assert control["kill_switch"] is True
    assert "imran.k" in str(last) and "incident-commander" in str(last)


def test_malformed_configuration_is_an_error_not_an_open_door():
    assert parse_operators("") == {}
    assert parse_operators(f"{SRE_TOKEN}=nadia.rahman:sre-oncall") == {SRE_TOKEN: ("nadia.rahman", "sre-oncall")}
    for bad in ("short=a:b", f"{SRE_TOKEN}=nadia.rahman", f"{SRE_TOKEN}:nadia:sre"):
        with pytest.raises(ValueError):
            parse_operators(bad)
