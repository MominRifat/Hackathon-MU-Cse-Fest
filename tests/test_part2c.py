"""Part II-c: R11 Git saga, Transactional Outbox + worker, R17 instances, R13 self-observation,
R14 learning, and the chaos test (statement Sections 18 and 19).

Everything is derived from the fixtures in play (CHABAGAN_FIXTURES may point at another seed).
"""
import json
import subprocess

import pytest
from conftest import FIXTURES
from fastapi.testclient import TestClient

from chabagan.adapters.api.app import create_app
from chabagan.adapters.clock import ManualClock
from chabagan.adapters.fixture.source import FixtureScenarioSource
from chabagan.adapters.reasoning.agent_rules import RulesReasoner
from chabagan.adapters.reasoning.guarded import BreakerReasoner
from chabagan.bootstrap import build
from chabagan.core.errors import Forbidden
from chabagan.core.ports import ReasoningRequest, ReasoningUnavailable
from chabagan.core.resilience import CircuitBreaker
from chabagan.core.selfobs import eval_page_burn, eval_self_heal, eval_worker
from chabagan.core.worker import Worker

SRE = ("nadia.rahman", "sre-oncall")
IC = ("imran.k", "incident-commander")


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("CHABAGAN_GITOPS_DIR", str(tmp_path / "gitops"))
    monkeypatch.setenv("CHABAGAN_NOTIFY_FILE", str(tmp_path / "notifications.jsonl"))
    monkeypatch.setenv("CHABAGAN_WORKER", "external")  # the tests drive workers explicitly


def platform(db=":memory:", sid="A"):
    clock = ManualClock(FixtureScenarioSource(base=FIXTURES).load(sid).context.decision_time)
    return build(db_path=str(db), corrected=False, fixtures=FIXTURES, clock=clock)


def drain(p, worker=None, rounds=50):
    w = worker or p.make_worker("test-worker")
    out = []
    for _ in range(rounds):
        done = w.run_once()
        out += done
        if not done:
            break
    return out


def approved_incident(p, sid="A"):
    """Open, confirm, plan and approve the first step; returns (incident id, key)."""
    iid = p.service.open_incident(sid)
    p.service.confirm_attribution(iid, *SRE)
    p.service.plan(iid)
    key = p.service.get(iid)["plan"]["steps"][0]["idempotency_key"]
    p.service.decide_approval(iid, key, *IC)
    return iid, key


def kinds(p, iid, t):
    return [h for h in p.service.history(iid) if h["type"] == t]


# ---------------------------------------------------------------- Transactional Outbox + worker


def test_queued_action_is_applied_by_the_worker_once_with_notifications_in_the_same_transaction():
    p = platform()
    iid, key = approved_incident(p)
    q = p.service.queue_execution(iid, key, *IC)
    assert q["queued"] and not kinds(p, iid, "action_executed")  # nothing applied in the request
    assert p.store.outbox_by_key(f"exec:{iid}/{key}").status == "pending"
    again = p.service.queue_execution(iid, key, *IC)  # a duplicate submission before the worker ran
    assert again.get("already_queued")
    drain(p)
    assert len(kinds(p, iid, "action_executed")) == 1
    replay = p.service.queue_execution(iid, key, *IC)  # after: answered from the stored outcome
    assert replay.get("replayed") and len(kinds(p, iid, "action_executed")) == 1
    # three submissions: one effect, and each duplicate on record (the one sent while it was still queued too)
    assert len(kinds(p, iid, "action_replayed")) == 2
    stats = p.store.outbox_stats(p.clock.now())
    assert stats["depth"] == 0 and stats["by_status"]["done"].get("notify", 0) >= 1


def test_a_worker_killed_mid_message_loses_its_lease_and_the_action_is_still_applied_once():
    p = platform()
    iid, key = approved_incident(p)
    p.service.queue_execution(iid, key, *IC)
    dead = p.make_worker("worker-dies")
    claimed = p.store.claim(dead.name, p.clock.now(), 30, kinds=("action.execute",))
    assert len(claimed) == 1
    # the dead worker even applied the side effect before dying (worst case): outcome stored, never acked
    p.service.execute(iid, key, *IC)
    other = p.make_worker("worker-2")
    assert not [d for d in other.run_once() if d["kind"] == "action.execute"]  # leased: not yet claimable
    p.clock.advance(seconds=31)
    drain(p, other)
    assert len(kinds(p, iid, "action_executed")) == 1 and len(kinds(p, iid, "action_replayed")) == 1
    assert p.store.outbox_by_key(f"exec:{iid}/{key}").status == "done"
    assert not p.store.complete(claimed[0].id, dead.name, {}, p.clock.now())  # the dead worker cannot ack


def test_idempotency_is_per_incident_so_a_second_incident_on_the_same_change_is_not_a_replay(tmp_path):
    p = platform(tmp_path / "two.db")
    first, key1 = approved_incident(p)
    p.service.queue_execution(first, key1, *IC)
    drain(p)
    p.service.escalate(first, *IC, reason="first incident handed over")
    second, key2 = approved_incident(p)
    assert key1 == key2  # plan keys derive from the change, not the incident
    out = p.service.queue_execution(second, key2, *IC)
    assert out["queued"] and not out.get("replayed")
    drain(p)
    assert len(kinds(p, first, "action_executed")) == 1 and len(kinds(p, second, "action_executed")) == 1
    assert not kinds(p, second, "action_replayed")


def test_failing_handler_backs_off_then_parks_the_message_as_dead():
    p = platform()
    p.store.enqueue("X", [__import__("chabagan.core.ports", fromlist=["OutboxMessage"]).OutboxMessage(
        "boom", {}, "boom:1")], p.clock.now())
    w = Worker(p.store, p.clock, {"boom": lambda m: 1 / 0}, "w")
    for _ in range(5):
        p.clock.advance(seconds=200)
        w.run_once()
    rec = p.store.outbox_by_key("boom:1")
    assert rec.status == "dead" and rec.attempts == 5 and "ZeroDivisionError" in rec.result["error"]


# ---------------------------------------------------------------- R11 Git saga


def saga_run(p, scenario, approve=True):
    v = p.sagas.start(scenario, *SRE)
    sid = v["saga_id"]
    for _ in range(40):
        drain(p)
        v = p.sagas.view(sid)
        if v["status"] == "waiting" and v["current"] == "approval":
            if approve is None:
                return v
            p.sagas.decide(sid, *IC, approve=approve)
            continue
        if v["status"] in ("completed", "escalated", "compensated", "refused"):
            break
    return v


def step(v, name):
    return next(s for s in v["steps"] if s["step"] == name)["result"]


def git(p, sid, *args):
    return subprocess.run(["git", *args], cwd=p.git.root / sid, capture_output=True, text=True).stdout


def test_revert_conflict_is_a_field_level_pr_that_keeps_the_emergency_change():
    p = platform()
    v = saga_run(p, "gitops-revert-conflict")
    assert v["status"] == "completed"
    plan = v["plan"]
    emerg = [k for k in plan["keeps"] if k["emergency"]]
    assert emerg and emerg[0]["change_record"]  # the EMERGENCY- commit and its change record are kept
    assert [e["field"] for e in plan["edits"]] and all(e["field"] not in emerg[0]["fields"] for e in plan["edits"])
    preview = step(v, "open_pr")["plain_revert_preview"]
    assert preview["file_restore_undoes"] and preview["file_restore_undoes"][0]["set_by"] == emerg[0]["id"]
    ci = step(v, "ci")
    assert ci["passed"] and any(c["name"] == f"keeps-{emerg[0]['id']}" and c["ok"] for c in ci["checks"])
    assert any(h["type"] == "owner_paged" for h in v["history"])  # the emergency change's owner is paged
    # the merge is a real Git merge commit on main; history was not rewritten
    log = git(p, v["saga_id"], "log", "--format=%s", "main")
    assert log.splitlines()[0].startswith("Merge PR-") and "Field-level revert" in log


def test_sync_window_defers_the_sync_and_bridges_with_an_approved_patch():
    p = platform()
    v = saga_run(p, "gitops-sync-window")
    assert v["status"] == "completed" and "bridge_patch" in v["plan"]["steps"]
    w = v["plan"]["sync_windows"][0]
    assert step(v, "sync")["at"] == w["end"] and step(v, "sync")["deferred_until"] == w["end"]
    assert step(v, "verify")["window"]["start"] == step(v, "bridge_patch")["at"]  # service restored before sync


def test_flux_interval_predicts_the_silent_regression_and_holds_verification_past_it():
    p = platform()
    v = saga_run(p, "gitops-flux-slow")
    plan = v["plan"]
    interval = plan["controller"]["interval_minutes"]
    assert plan["controller"]["kind"] == "flux" and "bridge_patch" not in plan["steps"]
    assert any("observed" in x and "undone" in x for x in plan["predictions"])  # 01:45 fix undone at 01:54
    ver = step(v, "verify")
    assert ver["hold_minutes"] > interval and ver["cause_removed"] and ver["symptom_resolved"]
    assert "would be reverted" in ver["counterfactual_out_of_band"]


def test_saga_refuses_when_git_is_not_the_path():
    p = platform()
    with pytest.raises(Forbidden):
        p.sagas.start("M", *SRE)  # cause already removed, symptom persists: no second revert
    with pytest.raises(Forbidden):
        p.sagas.start("K", *SRE)  # a feature flag is restored through its provider, not a revert PR


def test_rejection_compensates_in_reverse_and_abort_after_merge_reverts_with_a_new_commit():
    p = platform()
    v = saga_run(p, "gitops-revert-conflict", approve=False)
    assert v["status"] == "compensated" and v["compensated"] == ["open_pr"]
    assert f"chabagan/{v['saga_id'].lower()}" not in git(p, v["saga_id"], "branch")  # PR closed, branch gone
    # a second saga (I): merge, then a human aborts before sync -> merge reverted, then the PR closed
    v = p.sagas.start("I", *SRE)
    sid = v["saga_id"]
    for _ in range(10):  # one step at a time, as the worker would, until the merge is done
        p.sagas.advance(sid)
        cur = p.sagas.view(sid)
        if cur["current"] == "approval" and cur["status"] == "waiting":
            p.sagas.decide(sid, *IC, approve=True)
        if "merge" in [s["step"] for s in cur["steps"] if s["status"] == "done"]:
            break
    p.sagas.abort(sid, *IC, reason="wrong service window")
    drain(p)
    v = p.sagas.view(sid)
    assert v["status"] == "compensated" and v["compensated"] == ["merge", "open_pr"]
    subjects = git(p, sid, "log", "--format=%s", "main").splitlines()
    assert subjects[0].startswith("Compensate") and any(s.startswith("Merge PR-") for s in subjects)


def test_a_worker_killed_mid_saga_resumes_at_the_next_step_without_a_second_pr(tmp_path):
    p = platform(tmp_path / "s.db")
    sid = p.sagas.start("gitops-flux-slow", *SRE)["saga_id"]
    w1 = p.make_worker("w1")
    w1.run_once()  # safety chain
    claimed = p.store.claim("w1", p.clock.now(), 30, kinds=("saga.advance",))
    p.sagas.advance(sid)  # w1 opened the PR, then died before acking its message
    p.clock.advance(seconds=31)
    p2 = platform(tmp_path / "s.db")  # a fresh process on the same store
    p2.clock = p.clock
    for _ in range(10):
        drain(p2)
        if p2.sagas.view(sid)["status"] == "waiting":
            break
    assert claimed and p2.sagas.view(sid)["current"] == "approval"
    branches = [b for b in git(p2, sid, "branch").split() if b.startswith("chabagan/")]
    assert len(branches) == 1 and sum(h["type"] == "saga_step_done" for h in p2.sagas.view(sid)["history"]) == 2


# ---------------------------------------------------------------- R17: two instances, one shared store


def test_two_instances_share_idempotency_and_the_outbox(tmp_path):
    db = tmp_path / "shared.db"
    a, b = platform(db), platform(db)
    b.clock = a.clock
    a.instance, b.instance = "api-1", "api-2"
    ca, cb = TestClient(create_app(a)), TestClient(create_app(b))
    iid, key = approved_incident(a)
    assert cb.get(f"/incidents/{iid}").json()["status"] == a.service.get(iid)["status"]  # any instance reads it
    r = ca.post(f"/incidents/{iid}/actions", json={"idempotency_key": key, "actor": IC[0], "role": IC[1]})
    assert r.status_code == 202 and r.headers["X-Served-By"] == "api-1"  # queued; no worker yet
    drain(b, b.make_worker("worker-1"))  # the separate worker
    r2 = cb.post(f"/incidents/{iid}/actions", json={"idempotency_key": key, "actor": IC[0], "role": IC[1]})
    assert r2.status_code == 200 and r2.json()["replayed"] and r2.headers["X-Served-By"] == "api-2"
    assert len(kinds(b, iid, "action_executed")) == 1
    ready = cb.get("/ready").json()
    assert ready["ready"] and ready["dependencies"]["store"] == "ok" and ready["instance"] == "api-2"


# ---------------------------------------------------------------- R13: spans, own SLO, dead-man's switch, alerts


def test_spans_per_stage_and_worker_message_and_the_platform_slo():
    p = platform()
    c = TestClient(create_app(p))
    assert c.get("/advanced/I/analysis").status_code == 200
    names = {s["name"] for s in p.tracer.recent(500)}
    for stage in ("collect", "observe", "correlate", "attribute", "decide", "verify"):
        assert f"stage.{stage}" in names
    assert any(n.startswith("http.GET") for n in names)
    slo = c.get("/meta").json()["slo"]
    assert slo["short"]["requests"] >= 1 and slo["objective"]["availability"] == 0.995
    assert "chabagan_outbox_depth" in c.get("/metrics").text


def test_worker_alert_fires_on_a_stale_heartbeat_and_clears_when_the_worker_returns():
    p = platform()
    w = p.make_worker("w1")
    w.beat()
    assert not eval_worker(p.alerts, p.store.heartbeats(), p.store.outbox_stats(p.clock.now()), p.clock.now(), 30, 60)[
        "firing"]
    p.clock.advance(seconds=45)  # worker stopped: no heartbeat
    r = eval_worker(p.alerts, p.store.heartbeats(), p.store.outbox_stats(p.clock.now()), p.clock.now(), 30, 60)
    assert r["firing"] and r["deadman"]["tripped"]
    w.run_once()  # worker back
    r = eval_worker(p.alerts, p.store.heartbeats(), p.store.outbox_stats(p.clock.now()), p.clock.now(), 30, 60)
    assert not r["firing"]
    hist = [h["event"] for a in p.alerts.view()["alerts"] for h in a["history"]]
    assert hist == ["alert_firing", "alert_cleared"]


def test_page_burn_and_self_heal_alerts_fire_from_data_and_clear_after_the_saga():
    p = platform()
    v = saga_run(p, "gitops-flux-slow")
    r = p.advanced("gitops-flux-slow", keep_changes=True)
    ch = r.pop("_changes")
    pb = eval_page_burn(p.alerts, "gitops-flux-slow", r, v)
    sh = eval_self_heal(p.alerts, "gitops-flux-slow", ch, ("cha-bagan-ops",), v)
    assert pb and pb[0]["cleared"] and pb[0]["label"] == "simulated"
    assert sh and sh[0]["fired"] < sh[0]["cleared"]
    eval_page_burn(p.alerts, "gitops-flux-slow", r, v)  # a replay records nothing new
    alerts = p.alerts.view()["alerts"]
    assert sorted(a["alert"] for a in alerts) == ["indicator-page-burn", "self-heal-reverted-platform-action"]
    assert all([h["event"] for h in a["history"]] == ["alert_firing", "alert_cleared"] for a in alerts)


# ---------------------------------------------------------------- R14: calibration, PIR, corrections reused


def test_an_attribution_correction_visibly_changes_a_later_decision():
    p = platform()
    c = TestClient(create_app(p))
    before = c.get("/advanced/I/analysis").json()["attribute"]
    other = next(x for x in before["candidates"] if x["rank"] == 2)
    r = c.post("/learn/feedback", json={"scenario": "I", "actor": IC[0], "role": IC[1], "verdict": "correct",
                                        "change_id": other["id"], "reason": "the caller deploy, not the pool, is "
                                                                            "what changed behaviour here"})
    assert r.status_code == 201 and r.json()["correction_id"] == "COR-001"
    after = c.get("/advanced/I/analysis").json()
    assert after["attribute"]["primary"]["id"] == other["id"] != before["primary"]["id"]
    assert after["attribute"]["learned"]["correction_id"] == "COR-001"
    assert after["attribute"]["confidence"]["label"] == "medium"
    cal = c.get("/learn/calibration", params={"scenarios": "I,P"}).json()
    assert cal["attribution_precision"]["corrected"] == 1 and cal["attribution_precision"]["n"] == 1
    assert cal["evidence_path_validity"]["n"] == 2
    assert "insufficient_evidence" in cal["correct_abstention_rate"]["platform_abstained_on"].values()


def test_a_plan_edit_is_reused_on_a_later_incident_and_still_needs_approval():
    p = platform()
    iid = p.service.open_incident("A")
    p.service.confirm_attribution(iid, *SRE)
    p.service.plan(iid)
    key = p.service.get(iid)["plan"]["steps"][0]["idempotency_key"]
    edited = p.service.edit_plan(iid, key, "150", *IC, reason="restore to 150, not 200, during the freeze")
    p.service.escalate(iid, *IC, reason="handled by hand")
    later = p.service.open_incident("A")
    p.service.confirm_attribution(later, *SRE)
    p.service.plan(later)
    step0 = p.service.get(later)["plan"]["steps"][0]
    assert step0["to_value"] == "150" and step0["learned_from"]["incident"] == iid
    assert kinds(p, later, "correction_reused")
    assert edited["to_value"] == "150" and step0["verdict"] and step0["guards"]  # its own safety decision


def test_post_incident_review_is_drafted_from_history():
    p = platform()
    iid, key = approved_incident(p)
    p.service.execute(iid, key, *IC)
    c = TestClient(create_app(p))
    text = c.get(f"/incidents/{iid}/pir").text
    assert text.startswith(f"# Post-incident review: {iid}") and "| time | actor (role) | event |" in text
    assert "action_executed" in text


# ---------------------------------------------------------------- chaos: worker, Collector and LLM killed mid-incident


def test_chaos_kill_worker_collector_and_llm_mid_incident_loses_and_duplicates_nothing(tmp_path):
    p = platform(tmp_path / "chaos.db")
    iid, key = approved_incident(p)
    p.service.queue_execution(iid, key, *IC)
    # 1. the worker dies holding the action
    dying = p.store.claim("worker-1", p.clock.now(), 30, kinds=("action.execute",))
    p.store.beat("worker:worker-1", p.clock.now(), {})
    # 2. the Collector / metrics backend goes away mid-analysis: breaker opens, degraded mode is labelled
    p.telemetry.swap("traces", "tempo")
    p.telemetry.config["backends"]["tempo"] = "http://127.0.0.1:9"
    p.telemetry.swap("traces", "tempo")
    r = p.advanced("I")
    assert r["ended"] is None and any("traces backend unavailable" in d for d in r["degraded"])
    # 3. the LLM adapter dies: its breaker opens and the agent falls back to rules, labelled
    class Dead:
        name = "llm"

        def propose(self, request):
            raise ReasoningUnavailable("connection refused")

    br = BreakerReasoner(Dead(), RulesReasoner(), CircuitBreaker("llm", p.clock, 2, 60))
    state = p.agent()._state_for_model(p.service.get(iid))  # what the model would be shown
    req = ReasoningRequest(iid, "executor", state, ("wait", "execute_action"), ())
    outs = [br.propose(req) for _ in range(3)]
    assert br.breaker.state == "open" and all("degraded" in o.model for o in outs)
    # the dead-man's switch notices the stalled worker
    p.clock.advance(seconds=45)
    assert p.meta_tick()["firing"]
    # a new worker takes over after the lease expires; the action applies exactly once
    drain(p, p.make_worker("worker-2"))
    assert dying and len(kinds(p, iid, "action_executed")) == 1
    assert not p.meta_tick()["firing"]  # alert (2) clears; its notification goes through the outbox too
    drain(p, p.make_worker("worker-2"))
    stats = p.store.outbox_stats(p.clock.now())
    assert stats["depth"] == 0 and stats["dead"] == 0, [(m.kind, m.status, m.result) for m in p.store.outbox_messages()
                                                         if m.status != "done"]
    sent = [json.loads(x) for x in (tmp_path / "notifications.jsonl").read_text(encoding="utf-8").splitlines()]
    assert sum(n["kind"] == "action_executed" for n in sent) == 1  # one notification per effect, none lost
    assert [n["kind"] for n in sent if n["kind"].startswith("alert")] == ["alert_firing", "alert_cleared"]
