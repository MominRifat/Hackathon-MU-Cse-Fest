"""R1 against the organisers' acceptance cases (pset_final/tests/acceptance/cases-part1.json).

The expected numbers are read from the acceptance file, not typed in here, and
the fixtures can be swapped for a regenerated set (CHABAGAN_FIXTURES), so a
pass means the computation is right, not that it matches remembered values.
"""
import json

import pytest
from conftest import ACCEPTANCE, FIXTURES

from chabagan.adapters.config_yaml import load_slo
from chabagan.adapters.fixture.loader import load_scenario
from chabagan.core.burn import error_budget, evaluate_ladder
from chabagan.core.indicator import compare_paths, compute_from_metrics, compute_from_requests
from chabagan.core.slo import FILL_CLEAN

CASES = json.loads((ACCEPTANCE / "cases-part1.json").read_text(encoding="utf-8"))["cases"]
RULES = ("canary-route", "mesh-local-rate-limit", "retried-attempt")


def _expected(case, corrected):
    """Merge the 'corrected' overrides onto the Part I values where they exist."""
    exp = {
        "excluded": dict(case.get("excluded", {})),
        "user_visible": dict(case.get("user_visible", {})),
    }
    if corrected and "corrected" in case:
        for key in ("excluded", "user_visible"):
            exp[key].update(case["corrected"].get(key, {}))
    return exp


@pytest.fixture(scope="module")
def slo():
    return load_slo("payments-api")


def _run(case_id, corrected, slo):
    sc = load_scenario(case_id, corrected=corrected, base=FIXTURES)
    t = sc.telemetry
    return (
        sc,
        compute_from_requests(t.observations, t.window, slo),
        compute_from_metrics(t.metrics, t.window, slo),
    )


@pytest.mark.parametrize("corrected", [False, True], ids=["part1", "corrected"])
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_request_path_matches_acceptance(case, corrected, slo):
    _, res, _ = _run(case["id"], corrected, slo)
    exp = _expected(case, corrected)

    assert res.raw_total == case["requests"]
    if not corrected or "corrected" not in case:
        assert res.raw_errors == case["raw_errors"]
    for rule, count in exp["excluded"].items():
        assert res.exclusion(rule).removed_requests == count, rule

    uv = exp["user_visible"]
    if "errors" in uv:
        assert res.user_errors == uv["errors"]
    if "total" in uv:
        assert res.user_total == uv["total"]
    if "error_rate" in uv and not (corrected and "corrected" in case):
        assert res.user_error_rate == pytest.approx(uv["error_rate"], abs=5e-4)
    if "burn_rate" in uv:
        burn = res.user_error_rate / slo.error_budget_fraction
        assert burn == pytest.approx(uv["burn_rate"], rel=0.01)


@pytest.mark.parametrize("corrected", [False, True], ids=["part1", "corrected"])
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_metric_path_agrees_with_request_path(case, corrected, slo):
    _, by_req, by_met = _run(case["id"], corrected, slo)
    agreement = compare_paths(by_req, by_met)
    assert agreement.agree, agreement.detail


def test_without_rule_shows_the_consequence(slo):
    """B: switching the canary rule off brings back the 14.2% a dashboard would show."""
    _, res, _ = _run("B", False, slo)
    assert res.exclusion("canary-route").error_rate_without_rule == pytest.approx(0.142, abs=5e-4)
    assert res.user_error_rate == pytest.approx(0.007, abs=5e-4)


def test_retry_amplification_is_not_charged_twice(slo):
    """D: retried attempts are removed, so the budget is charged on 4%, not 11.1%."""
    _, res, _ = _run("D", False, slo)
    assert res.raw_error_rate == pytest.approx(3600 / 32400)
    assert res.user_error_rate == pytest.approx(0.04)
    assert error_budget(res, slo).failures_charged == res.user_errors


def test_appendix_c_budget(slo):
    _, res, _ = _run("A", False, slo)
    budget = error_budget(res, slo)
    assert budget.allowed_failures == pytest.approx(259_200)
    assert budget.consumed_fraction == pytest.approx(0.0164, abs=1e-4)


def test_two_windows_both_required(slo):
    """A: pages on the Part I reading; on the clean-prior reading the 1h burn is 11.8x (Section 17 item 5)."""
    _, res, _ = _run("A", False, slo)
    same_rate = evaluate_ladder(res, slo)
    assert same_rate.pages and same_rate.highest_tier == 1

    clean = evaluate_ladder(res, slo.with_fill(FILL_CLEAN))
    tier1 = clean.tiers[0]
    assert tier1.short.burn == pytest.approx(142)
    assert tier1.long.burn == pytest.approx(11.83, abs=0.01)
    assert not tier1.fires  # short window alone is not enough


def test_canary_does_not_page(slo):
    _, res, _ = _run("B", True, slo)
    assert not evaluate_ladder(res, slo).pages


def test_objective_change_recomputes_without_reingest(slo):
    """Same stored result, objective 99.9% -> 99%: burn, budget and tiers move."""
    _, res, _ = _run("C", False, slo)
    strict = evaluate_ladder(res, slo)
    loose_slo = slo.with_objective(0.99)
    loose = evaluate_ladder(res, loose_slo)
    assert strict.single_window.burn == pytest.approx(5.0)
    assert loose.single_window.burn == pytest.approx(0.5)
    # 5x is below 14.4x; tiers 2-4 need a short window the 5-minute fixture does not hold
    assert strict.fired == () and loose.fired == ()
    _, a, _ = _run("A", False, slo)
    assert {t.tier for t in evaluate_ladder(a, slo).fired} == {1}  # 142x pages
    assert evaluate_ladder(a, loose_slo).fired == ()  # 14.2x at 99% is below 14.4x
    assert error_budget(res, loose_slo).allowed_failures == pytest.approx(
        10 * error_budget(res, slo).allowed_failures
    )


def test_disabled_rule_is_reported_not_hidden(slo):
    off = slo.without_rule("mesh-local-rate-limit")
    _, res, _ = _run("C", False, off)
    report = res.exclusion("mesh-local-rate-limit")
    assert not report.enabled and report.removed_requests == 0
    assert res.user_error_rate == pytest.approx(9105 / 30000)


def test_canary_scenario_does_not_page(slo):
    """B: 181 / 25,920 = 0.7%, a 7x burn, below the 14.4x page threshold (Appendix C)."""
    _, res, _ = _run("B", False, slo)
    lad = evaluate_ladder(res, slo)
    assert lad.single_window.burn == pytest.approx(7.0, abs=0.05)
    assert not lad.pages and lad.fired == ()
    assert [t.evaluable for t in lad.tiers] == [True, False, False, False]
