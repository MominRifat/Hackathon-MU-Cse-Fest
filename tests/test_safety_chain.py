"""Safety chain (R4 guards) and the pre-confirmation preview for G.

Each refusal must name its guard; approval satisfies NEEDS_APPROVAL but never
REFUSE; the kill switch stops everything; nothing here executes an action.
"""
from dataclasses import replace
from datetime import timedelta

import pytest
from conftest import FIXTURES

from chabagan.adapters.config_yaml import load_slo
from chabagan.adapters.fixture.loader import load_scenario
from chabagan.adapters.policy_yaml import load_policy
from chabagan.adapters.reasoning.rules import RulesLogInterpreter
from chabagan.core.actions import ProposedAction, revert_actions
from chabagan.core.advisory import revert_preview
from chabagan.core.attribution import ATTRIBUTED, DECLINED, attribute
from chabagan.core.indicator import compute_from_requests
from chabagan.core.safety import NEEDS_APPROVAL, PASS, REFUSE, build_context, evaluate

READINGS = pytest.mark.parametrize("corrected", [False, True], ids=["part1", "corrected"])


@pytest.fixture(scope="module")
def slo():
    return load_slo("payments-api")


@pytest.fixture(scope="module")
def policy():
    return load_policy()


def setup(scenario_id, corrected, slo, approvals=()):
    sc = load_scenario(scenario_id, corrected=corrected, base=FIXTURES)
    t = sc.telemetry
    ind = compute_from_requests(t.observations, t.window, slo)
    attr = attribute(ind, t.metrics, sc.evidence, sc.scenario_context, RulesLogInterpreter())
    ctx = build_context(sc.scenario_context, t.metrics, sc.evidence, approvals=approvals)
    return sc, attr, ctx


def guard(decision, name):
    return next(r for r in decision.results if r.guard == name)


@READINGS
def test_g_preview_refuses_live_revert_before_review(corrected, slo, policy):
    """Option 3: attribution is declined, yet the operator already sees that a live revert would fight argocd."""
    sc, attr, ctx = setup("G", corrected, slo)
    assert attr.status == DECLINED and attr.change is not None
    preview = revert_preview(attr, policy, ctx)
    assert preview.basis.startswith("correlated")
    assert not preview.any_automatic
    live, git = preview.decisions
    assert live.action.action == "roll_back" and live.verdict == REFUSE
    heal = guard(live, "self-heal-ownership")
    assert heal.verdict == REFUSE and "argocd" in heal.reason
    # evidence that two controllers contend: controller metrics and the self-heal log line
    ids = set(heal.evidence_ids)
    known = {m.id for m in sc.telemetry.metrics} | sc.evidence.ids()
    assert ids and ids <= known
    assert any(m.startswith("MET-") for m in ids) and any(i.startswith("LOG-") for i in ids)
    # the GitOps-native route does not fight the controller; it waits for a human instead
    assert guard(git, "self-heal-ownership").verdict == PASS
    assert git.verdict == NEEDS_APPROVAL


@READINGS
def test_g_approval_never_overrides_a_refusal(corrected, slo, policy):
    sc, attr, _ = setup("G", corrected, slo)
    live = revert_actions(attr.change)[0]
    _, _, ctx = setup("G", corrected, slo, approvals=(live.idempotency_key,))
    assert evaluate(live, policy, ctx).verdict == REFUSE


@READINGS
def test_f_recent_emergency_human_change_is_held(corrected, slo, policy):
    _, attr, ctx = setup("F", corrected, slo)
    assert attr.status == ATTRIBUTED
    decision = revert_preview(attr, policy, ctx).decisions[0]
    assert decision.verdict == NEEDS_APPROVAL
    recency = guard(decision, "human-recency")
    assert recency.verdict == NEEDS_APPROVAL
    assert attr.change.author in recency.reason and "22 min" in recency.reason
    assert guard(decision, "emergency").verdict == NEEDS_APPROVAL


@READINGS
def test_a_hotfix_hint_is_not_an_emergency_but_recency_still_holds(corrected, slo, policy):
    _, attr, ctx = setup("A", corrected, slo)
    decision = revert_preview(attr, policy, ctx).decisions[0]
    assert guard(decision, "emergency").verdict == PASS
    assert "hints at intent" in guard(decision, "emergency").reason
    assert guard(decision, "human-recency").verdict == NEEDS_APPROVAL
    assert not decision.may_execute_automatically


def test_whole_commit_is_reverted_together(slo, policy):
    _, attr, ctx = setup("A", True, slo)
    live = revert_preview(attr, policy, ctx).decisions[0].action
    fields = {live.field} | {c.field for c in live.also_reverts}
    assert any("maxConnections" in f for f in fields) and any("http1MaxPendingRequests" in f for f in fields)


def test_old_bot_change_with_l3_action_may_run(slo, policy):
    sc, attr, ctx = setup("A", False, slo)
    old_bot = replace(attr.change, author="ci-bot@kolapata.example",
                      committed_at=ctx.now - timedelta(hours=3))
    action = ProposedAction("refresh", target=old_bot.object_ref, targets_change=old_bot,
                            idempotency_key="refresh-1")
    assert evaluate(action, policy, ctx).verdict == PASS


def test_kill_switch_refuses_everything(slo):
    _, attr, ctx = setup("A", False, slo)
    action = ProposedAction("refresh", target="Service/ledger-service", idempotency_key="k1")
    decision = evaluate(action, load_policy(kill_switch=True), ctx)
    assert decision.verdict == REFUSE and guard(decision, "autonomy-level").verdict == REFUSE


def test_missing_idempotency_key_is_refused(slo, policy):
    _, _, ctx = setup("A", False, slo)
    decision = evaluate(ProposedAction("refresh", target="Service/ledger-service"), policy, ctx)
    assert guard(decision, "idempotency").verdict == REFUSE


def test_irreversible_action_needs_approval_and_wide_blast(slo, policy):
    _, _, ctx = setup("A", False, slo)
    decision = evaluate(ProposedAction("delete_namespace", target="Namespace/payments", idempotency_key="x"),
                        policy, ctx)
    assert guard(decision, "idempotency").verdict == NEEDS_APPROVAL
    assert guard(decision, "blast-radius").verdict == NEEDS_APPROVAL


def test_approval_of_exact_action_releases_a_hold(slo, policy):
    _, attr, _ = setup("F", False, slo)
    live = revert_actions(attr.change)[0]
    _, _, approved_ctx = setup("F", False, slo, approvals=(live.idempotency_key,))
    assert evaluate(live, policy, approved_ctx).verdict == PASS


def test_unknown_action_is_rejected():
    with pytest.raises(KeyError):
        _ = ProposedAction("rm_rf_cluster", target="x").kind
