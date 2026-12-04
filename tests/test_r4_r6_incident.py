"""R4-R6 end to end: plan, safety, idempotent execution, verification, closure, escalation.

Driven only through the IncidentService (the same port an API would use),
against the simulated cluster. Scenario letters pick fixtures; every
assertion checks behaviour and values, never record ids.
"""
from pathlib import Path

import pytest
from conftest import FIXTURES

from chabagan.adapters.clock import ManualClock
from chabagan.adapters.config_yaml import load_slo
from chabagan.adapters.fixture.source import FixtureScenarioSource
from chabagan.adapters.policy_yaml import load_policy, load_service_settings
from chabagan.adapters.reasoning.rules import RulesLogInterpreter
from chabagan.adapters.remediation_sim import SimulatedCluster, SimulatedClusterFactory
from chabagan.adapters.store_sqlite import SqliteEventStore
from chabagan.core.actions import LADDER, revert_actions
from chabagan.core.errors import (
    ActionRefused,
    ApprovalRequired,
    Forbidden,
    InvalidInput,
    InvalidTransition,
    NotFound,
    RecentHumanChange,
    Unavailable,
    VerificationRequired,
)
from chabagan.core.incident import IncidentService

SRE = ("nadia.rahman", "sre-oncall")
IC = ("imran.k", "incident-commander")
READINGS = pytest.mark.parametrize("corrected", [False, True], ids=["part1", "corrected"])


@pytest.fixture(scope="module")
def slo():
    return load_slo("payments-api")


def make(slo, sid, corrected=False, store=None, factory=None):
    src = FixtureScenarioSource(corrected=corrected, base=FIXTURES)
    bundle = src.load(sid)
    clock = ManualClock(bundle.context.decision_time or bundle.telemetry.window.end)
    svc = IncidentService(store or SqliteEventStore(), src, factory or SimulatedClusterFactory(slo), clock, slo,
                          load_policy(), RulesLogInterpreter(), load_service_settings())
    return svc, clock


def types(svc, iid):
    return [h["type"] for h in svc.history(iid)]


def pending_key(svc, iid):
    return [h for h in svc.history(iid) if h["type"] == "approval_requested"][-1]["data"]["idempotency_key"]


def to_approval(svc, iid, **confirm):
    svc.confirm_attribution(iid, *SRE, **confirm)
    return svc.plan(iid)


def run_to_verifying(svc, iid):
    to_approval(svc, iid)
    key = pending_key(svc, iid)
    svc.decide_approval(iid, key, *IC)
    return key, svc.execute(iid, key, *IC)


# ---------------------------------------------------------------- R4 plan


@READINGS
def test_plan_is_ordered_classified_and_never_restarts(slo, corrected):
    for sid in "ABCF":
        svc, _ = make(slo, sid, corrected)
        iid = svc.open_incident(sid)
        steps = to_approval(svc, iid)["steps"]
        ranks = [LADDER.index(s["ladder_level"]) for s in steps]
        assert ranks == sorted(ranks), "least to most invasive"
        assert steps[-1]["action"] == "escalate"
        for s in steps:
            assert s["ladder_level"] and s["idempotency"] and s["reversibility"] and s["blast_radius"]
            assert s["action"] != "restart_workload"


def test_recent_human_change_is_refused_with_author_and_age(slo):
    svc, _ = make(slo, "A")
    iid = svc.open_incident("A")
    to_approval(svc, iid)
    with pytest.raises(RecentHumanChange) as err:
        svc.execute(iid, pending_key(svc, iid), "chabagan-agent")
    assert "farhana.akter" in err.value.detail and "min" in err.value.detail
    assert err.value.state == "AWAITING_APPROVAL"
    assert svc.get(iid)["status"] == "AWAITING_APPROVAL"  # prior state retained
    assert types(svc, iid)[-1] == "action_refused"  # and the refusal recorded


@READINGS
def test_emergency_human_change_needs_approval_with_audit(slo, corrected):
    svc, _ = make(slo, "F", corrected)
    iid = svc.open_incident("F")
    assert to_approval(svc, iid)["outcome"] == "await_approval"
    req = [h for h in svc.history(iid) if h["type"] == "approval_requested"][-1]
    guards = {b["guard"]: b["reason"] for b in req["data"]["blocking"]}
    assert "human-recency" in guards and "22 min" in guards["human-recency"]
    assert "emergency" in guards
    assert "action_executed" not in types(svc, iid)  # proposed, not executed


def test_non_idempotent_action_is_held_with_reason(slo):
    svc, _ = make(slo, "E")
    iid = svc.open_incident("E")
    assert svc.get(iid)["status"] == "NEEDS_REVIEW"
    first = to_approval(svc, iid)["steps"][0]
    assert first["action"] == "quarantine" and first["idempotency"] == "non-idempotent"
    assert first["verdict"] == "needs_approval"
    assert any("non-idempotent" in g["reason"] for g in first["guards"] if g["verdict"] != "pass")
    with pytest.raises(ApprovalRequired):
        svc.execute(iid, first["idempotency_key"], "chabagan-agent")


@READINGS
def test_self_heal_conflict_refuses_escalates_and_names_controller(slo, corrected):
    svc, _ = make(slo, "G", corrected)
    iid = svc.open_incident("G")
    assert svc.get(iid)["status"] == "NEEDS_REVIEW"  # correlated only, until a reviewer confirms
    plan = to_approval(svc, iid)
    assert plan["outcome"] == "escalate"
    assert svc.get(iid)["status"] == "ESCALATED"
    refusal = [h for h in svc.history(iid) if h["type"] == "action_refused"][-1]["data"]
    selfheal = next(b for b in refusal["blocking"] if b["guard"] == "self-heal-ownership")
    assert "argocd" in selfheal["reason"] and selfheal["evidence"]
    with pytest.raises(ActionRefused):  # approval or not, a refusal stands
        svc.execute(iid, plan["steps"][0]["idempotency_key"], *IC)
    # a human resumes: the Git route is the safe alternative, and it needs approval
    plan2 = svc.resume(iid, *IC)
    assert [s["action"] for s in plan2["steps"]] == ["open_revert_pr", "escalate"]
    key = plan2["steps"][0]["idempotency_key"]
    svc.decide_approval(iid, key, *IC)
    out = svc.execute(iid, key, *IC)
    assert out["via"] == "git" and out["simulated"] is True
    assert svc.verify(iid)["recovered"] is True


def test_simulated_self_heal_reverts_out_of_band_write(slo):
    bundle = FixtureScenarioSource(base=FIXTURES).load("G")
    change = next(c for c in bundle.evidence.changes if c.current_value == "20")
    live, git = revert_actions(change)
    world = SimulatedCluster(bundle, slo)
    world.apply(live)
    tel = world.observe(60)
    assert any("self-heal reverted" in n for n in world.notes)
    assert sum(not o.is_success for o in tel.observations) / len(tel.observations) > 0.1
    world = SimulatedCluster(bundle, slo)
    world.apply(git)
    tel = world.observe(60)
    assert sum(not o.is_success for o in tel.observations) / len(tel.observations) < 0.001


# ---------------------------------------------------------------- R5 execute


def test_replay_applies_once_and_records_the_replay(slo):
    svc, _ = make(slo, "A")
    iid = svc.open_incident("A")
    key, first = run_to_verifying(svc, iid)
    assert first["before"] == "20" and first["after"] == "200"
    assert first["approved_by"] == [IC[0]] and first["justified_by"]["evidence"]["spans"]
    again = svc.execute(iid, key, *IC)
    assert again["replayed"] is True and again["after"] == first["after"]
    t = types(svc, iid)
    assert t.count("action_executed") == 1 and t.count("action_replayed") == 1
    svc.verify(iid)
    svc.close(iid, *IC)
    # idempotency is checked before state: a replay after closure still gets the original outcome
    assert svc.execute(iid, key, *IC)["replayed"] is True
    assert svc.get(iid)["status"] == "RESOLVED"


def test_the_three_409s_are_distinct(slo):
    svc, _ = make(slo, "A")
    iid = svc.open_incident("A")
    with pytest.raises(ApprovalRequired) as approval:  # cause not yet confirmed
        svc.plan(iid)
    to_approval(svc, iid)
    with pytest.raises(RecentHumanChange) as human:
        svc.execute(iid, pending_key(svc, iid), "chabagan-agent")
    with pytest.raises(InvalidTransition) as transition:
        svc.verify(iid)
    errs = (approval.value, human.value, transition.value)
    assert len({e.code for e in errs}) == 3 and {e.http_status for e in errs} == {409}


def test_validation_order_and_lookups(slo):
    svc, _ = make(slo, "A")
    with pytest.raises(NotFound):
        svc.get("INC-999")
    with pytest.raises(NotFound):
        svc.open_incident("ZZ")
    iid = svc.open_incident("A")
    with pytest.raises(NotFound):  # unknown change: never substitute another
        svc.confirm_attribution(iid, *SRE, change_event="deadbeef")
    with pytest.raises(Forbidden):
        svc.confirm_attribution(iid, "chabagan-agent", "sre-oncall")
    to_approval(svc, iid)
    with pytest.raises(InvalidInput):
        svc.execute(iid, "", *IC)
    with pytest.raises(NotFound):
        svc.execute(iid, "revert:unknown", *IC)
    with pytest.raises(Forbidden):  # the agent cannot approve its own plan
        svc.decide_approval(iid, pending_key(svc, iid), "chabagan-agent", "platform")


def test_multi_field_commit_resolves_by_field(slo):
    svc, _ = make(slo, "A", corrected=True)
    iid = svc.open_incident("A")
    _, out = run_to_verifying(svc, iid)
    assert "http1MaxPendingRequests" in out["field"]
    assert any("maxConnections" in a["field"] for a in out["also_reverts"])


# ---------------------------------------------------------------- R6 verify and close


@READINGS
def test_full_chain_closes_with_budget(slo, corrected):
    svc, _ = make(slo, "A", corrected)
    iid = svc.open_incident("A")
    run_to_verifying(svc, iid)
    with pytest.raises(VerificationRequired):  # an executed action is not a recovery
        svc.close(iid, *IC)
    assert "closure_refused" in types(svc, iid) and svc.get(iid)["status"] == "VERIFYING"
    v = svc.verify(iid)
    assert v["recovered"] and v["sli_after"] >= 0.999
    closure = svc.close(iid, *IC)
    assert 0.016 < closure["budget_consumed"] < 0.02  # Appendix C: 1.64% for the window, plus the hold
    inc = svc.get(iid)
    assert inc["status"] == "RESOLVED" and inc["closure"]["budget_consumed"] == closure["budget_consumed"]


def test_closure_without_verification_is_refused_from_any_state(slo):
    svc, _ = make(slo, "A")
    iid = svc.open_incident("A")
    with pytest.raises(VerificationRequired) as err:
        svc.close(iid, *IC)
    assert err.value.state == "ATTRIBUTED"
    assert svc.get(iid)["status"] == "ATTRIBUTED"


def test_failed_verification_returns_to_planning_with_next_rung(slo):
    svc, _ = make(slo, "B")  # part1 reading: the stable subset itself burns budget
    iid = svc.open_incident("B")
    key, _ = run_to_verifying(svc, iid)
    v = svc.verify(iid)
    assert v["recovered"] is False and v["reason"]
    failed = [h for h in svc.history(iid) if h["type"] == "verification_failed"][-1]
    assert failed["to"] == "PLANNING"
    assert svc.get(iid)["status"] == "AWAITING_APPROVAL"
    assert pending_key(svc, iid) != key  # the next rung, not the same action again


@READINGS
def test_failed_remediation_escalates_without_looping(slo, corrected):
    svc, _ = make(slo, "H", corrected)
    iid = svc.open_incident("H")
    run_to_verifying(svc, iid)
    assert svc.verify(iid)["recovered"] is False
    inc = svc.get(iid)
    assert inc["status"] == "ESCALATED"
    assert types(svc, iid).count("action_executed") == 1
    bundle = inc["escalations"][-1]
    assert bundle["attribution"]["evidence"]["metrics"] and bundle["last_verification"]
    assert any("already failed" in s for s in inc["plan"]["skipped"])  # Git revert to the same value
    # the platform's own status and history stay readable while the monitored service is down
    assert svc.history(iid) and svc.list(status="ESCALATED")


def test_upstream_fault_runs_l3_action_then_escalates(slo):
    svc, _ = make(slo, "D")
    iid = svc.open_incident("D")
    svc.confirm_attribution(iid, *SRE)
    plan = svc.plan(iid)
    assert plan["steps"][0]["action"] == "circuit_break_single_route" and plan["outcome"] == "execute"
    assert svc.get(iid)["status"] == "VERIFYING"
    svc.verify(iid)
    assert svc.get(iid)["status"] == "ESCALATED"


def test_reject_reopen_and_invalid_transitions(slo):
    svc, _ = make(slo, "A")
    iid = svc.open_incident("A")
    to_approval(svc, iid)
    svc.decide_approval(iid, pending_key(svc, iid), *IC, decision="reject")
    assert svc.get(iid)["status"] == "NEEDS_REVIEW"
    with pytest.raises(InvalidTransition):
        svc.plan(iid)

    svc2, _ = make(slo, "A")
    iid2 = svc2.open_incident("A")
    run_to_verifying(svc2, iid2)
    svc2.verify(iid2)
    first = svc2.close(iid2, *IC)
    with pytest.raises(InvalidTransition):
        svc2.close(iid2, *IC)
    svc2.reopen(iid2, *IC, reason="errors returned after the freeze")
    inc = svc2.get(iid2)
    assert inc["status"] == "ATTRIBUTED" and inc["closure"] is None
    assert inc["previous_closures"][0]["budget_consumed"] == first["budget_consumed"]


def test_approval_timeout_escalates_never_approves(slo):
    svc, clock = make(slo, "A")
    iid = svc.open_incident("A")
    to_approval(svc, iid)
    clock.advance(minutes=11)
    assert svc.expire_approvals() == [iid]
    assert svc.get(iid)["status"] == "ESCALATED"
    assert "action_approved" not in types(svc, iid)


def test_unobservable_telemetry_keeps_state_and_records_failure(slo):
    class Down(SimulatedClusterFactory):
        def __call__(self, bundle, applied):
            world = super().__call__(bundle, applied)

            def observe(seconds):
                raise ConnectionError("collector unreachable")

            world.observe = observe
            return world

    svc, _ = make(slo, "A", factory=Down(slo))
    iid = svc.open_incident("A")
    run_to_verifying(svc, iid)
    with pytest.raises(Unavailable):
        svc.verify(iid)
    assert svc.get(iid)["status"] == "VERIFYING" and types(svc, iid)[-1] == "processing_failed"


def test_store_failure_fails_closed(slo):
    store = SqliteEventStore()
    svc, _ = make(slo, "A", store=store)
    store.close()
    with pytest.raises(Unavailable):
        svc.open_incident("A")


def test_history_and_budget_survive_restart(slo, tmp_path: Path):
    db = tmp_path / "platform.db"
    svc, _ = make(slo, "A", store=SqliteEventStore(db))
    iid = svc.open_incident("A")
    key, _ = run_to_verifying(svc, iid)
    svc.verify(iid)
    closure = svc.close(iid, *IC)
    svc.store.close()

    svc2, _ = make(slo, "A", store=SqliteEventStore(db))
    inc = svc2.get(iid)
    assert inc["status"] == "RESOLVED" and inc["budget_consumed"] == closure["budget_consumed"]
    assert svc2.execute(iid, key, *IC)["replayed"] is True  # idempotency survives the restart too
    assert types(svc2, iid).count("action_executed") == 1
    assert svc2.open_incident("A") != iid  # ids keep counting after the restart
    svc2.store.close()


def test_processing_and_decision_events_are_separate(slo):
    svc, _ = make(slo, "A")
    iid = svc.open_incident("A")
    run_to_verifying(svc, iid)
    kinds = {h["type"]: h["kind"] for h in svc.history(iid)}
    assert kinds["cause_attributed"] == "processing" and kinds["attribution_confirmed"] == "decision"
    assert kinds["action_executed"] == "processing" and kinds["action_approved"] == "decision"
    for h in svc.history(iid):
        assert h["type"] and h["at"] and h["actor"] and h["role"] and (h["note"] or h["data"])
