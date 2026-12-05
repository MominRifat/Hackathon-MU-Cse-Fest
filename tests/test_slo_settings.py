"""R1: the objective and exclusions change at run time. The same stored telemetry is evaluated again; nothing
is re-ingested, nothing restarts, and a second instance on the same store sees the change."""
import pytest
from conftest import FIXTURES
from fastapi.testclient import TestClient

from chabagan.adapters.api.app import create_app
from chabagan.adapters.clock import ManualClock
from chabagan.bootstrap import build

SRE = {"actor": "nadia.rahman", "role": "sre-oncall"}


def client(tmp_path):
    probe = build(db_path=":memory:", corrected=False, fixtures=FIXTURES)
    start = probe.scenarios.load("A").context.decision_time
    platform = build(db_path=str(tmp_path / "api.db"), corrected=False, fixtures=FIXTURES, clock=ManualClock(start))
    return TestClient(create_app(platform, operators={})), platform


def peak(e):
    return max(t["long"] for t in e["burn"]["tiers"])


def evaluate(c, scenario="A"):
    return c.get("/slo/evaluate", params={"scenario": scenario}).json()


def test_objective_change_recomputes_on_every_instance_without_touching_history(tmp_path):
    c, _ = client(tmp_path)
    other, _ = client(tmp_path)  # a second API instance on the same store
    iid = c.post("/incidents", json={"scenario": "A"}).json()["id"]
    before = evaluate(c)
    assert before["objective"] == 0.999 and before["burn"]["highest_tier"] == 1

    view = c.post("/slo", json={**SRE, "reason": "review at 99%", "objective": 0.99}).json()
    assert view["objective"] == 0.99 and view["overridden"] and view["configured"]["objective"] == 0.999

    for inst in (c, other):
        after = evaluate(inst)
        assert after["requests_path"] == before["requests_path"]  # the same requests, counted the same way
        assert peak(after) == pytest.approx(peak(before) / 10) and after["burn"]["highest_tier"] is None  # 14.2x
        assert after["budget"]["consumed_fraction"] == pytest.approx(before["budget"]["consumed_fraction"] / 10)
        assert inst.get("/slo").json()["objective"] == 0.99

    # what was recorded at detection is history; the budget view shows both
    assert c.get(f"/incidents/{iid}").json()["indicator"]["objective"] == 0.999
    row = other.get("/slo/budget").json()[0]
    assert row["id"] == iid and row["recorded"]["objective"] == 0.999 and row["now"]["objective"] == 0.99
    # a new incident on the same telemetry is opened under the settings in use
    assert c.post("/incidents", json={"scenario": "A"}).json()["indicator"]["objective"] == 0.99

    back = c.post("/slo", json={**SRE, "reason": "done", "reset": True}).json()
    assert back["objective"] == 0.999 and not back["overridden"] and len(back["changes"]) == 2
    assert peak(evaluate(other)) == pytest.approx(peak(before))


def test_exclusion_rule_and_fill_policy_are_switches(tmp_path):
    c, _ = client(tmp_path)
    b = evaluate(c, "B")
    assert b["requests_path"]["user_visible"][1] < b["requests_path"]["raw"][1]  # canary traffic is excluded
    c.post("/slo", json={**SRE, "reason": "count the canary", "exclusions": {"canary-route": False}})
    b2 = evaluate(c, "B")
    assert b2["requests_path"]["user_visible"] == b2["requests_path"]["raw"] == b["requests_path"]["raw"]
    assert b2["metrics_path"]["user_visible"] == b2["requests_path"]["user_visible"] and b2["paths_agree"]
    assert next(x for x in b2["exclusions"] if x["rule"] == "canary-route")["enabled"] is False
    assert peak(b2) > peak(b)

    a = evaluate(c)
    c.post("/slo", json={**SRE, "reason": "Section 17 reading", "long_window_fill": "assume_clean"})
    a2 = evaluate(c)
    assert a2["burn"]["fill_policy"] == "assume_clean" and peak(a2) < peak(a)
    assert a2["requests_path"] == a["requests_path"]


def test_only_a_named_human_with_a_reason_and_valid_values(tmp_path):
    c, _ = client(tmp_path)
    for body, status, code in (
            ({"actor": "cha-bagan-ops", "role": "platform", "reason": "x", "objective": 0.9}, 403, "FORBIDDEN"),
            ({**SRE, "objective": 0.99}, 422, "INVALID_INPUT"),
            ({**SRE, "reason": "x", "objective": 1.2}, 422, "INVALID_INPUT"),
            ({**SRE, "reason": "x", "exclusions": {"no-such-rule": True}}, 422, "INVALID_INPUT"),
            ({**SRE, "reason": "x", "long_window_fill": "guess"}, 422, "INVALID_INPUT"),
            ({**SRE, "reason": "x"}, 422, "INVALID_INPUT")):
        r = c.post("/slo", json=body)
        assert (r.status_code, r.json()["error"]) == (status, code), r.text
    view = c.get("/slo").json()
    assert view["objective"] == 0.999 and not view["overridden"] and view["changes"] == []
    assert len(view["burn_rate_ladder"]) == 4
