"""R2 attribution and R3 blast radius / severity on scenarios A-H.

Expected objects, fields and commits for A come from the acceptance file;
the other checks assert behaviour (attributed vs declined, severity, what is
named and what is ruled out), not record identifiers.
"""
import json
from dataclasses import replace

import pytest
from conftest import ACCEPTANCE, FIXTURES

from chabagan.adapters.config_yaml import load_slo
from chabagan.adapters.fixture.loader import load_scenario
from chabagan.adapters.reasoning.rules import RulesLogInterpreter
from chabagan.core.attribution import ATTRIBUTED, DECLINED, KIND_UPSTREAM, KIND_WORKLOAD, attribute
from chabagan.core.blast import SEV1, SEV2, assess
from chabagan.core.burn import evaluate_ladder
from chabagan.core.indicator import compute_from_requests
from chabagan.core.ports import LogReading

CASES = {c["id"]: c for c in json.loads((ACCEPTANCE / "cases-part1.json").read_text(encoding="utf-8"))["cases"]}
READINGS = pytest.mark.parametrize("corrected", [False, True], ids=["part1", "corrected"])


@pytest.fixture(scope="module")
def slo():
    return load_slo("payments-api")


def run(scenario_id, corrected, slo, mutate=None):
    sc = load_scenario(scenario_id, corrected=corrected, base=FIXTURES)
    t = sc.telemetry
    evidence = mutate(sc.evidence) if mutate else sc.evidence
    ind = compute_from_requests(t.observations, t.window, slo)
    ladder = evaluate_ladder(ind, slo)
    attr = attribute(ind, t.metrics, evidence, sc.scenario_context, RulesLogInterpreter())
    blast = assess(ind, t.observations, ladder, attr, t.metrics, evidence, sc.scenario_context, slo)
    return sc, attr, blast


def _evidence_exists(sc, attr):
    known = sc.evidence.ids() | {m.id for m in sc.telemetry.metrics}
    for kind in ("metrics", "logs", "spans"):
        assert attr.evidence[kind], f"no {kind} evidence"
        assert set(attr.evidence[kind]) <= known, f"invented {kind} id"


@READINGS
def test_a_pool_collapse(corrected, slo):
    exp = CASES["A"]["attribution"]
    sc, attr, blast = run("A", corrected, slo)
    assert attr.status == ATTRIBUTED
    assert attr.change.object_ref == exp["object"]
    assert attr.change.change_ref == exp["change_event"]
    fields = {attr.change.field} | {c.field for c in attr.related_changes}
    assert exp["field"] in fields
    mc = next(c for c in [attr.change, *attr.related_changes] if c.field == exp["field"])
    assert (mc.previous_value, mc.current_value) == (exp["previous_value"], exp["current_value"])
    if corrected:  # Section 17 items 2-3: pending overflow counts the 503s
        assert any("http1MaxPendingRequests" in f for f in fields)
        assert attr.distinguishing_metric == "upstream_rq_pending_overflow"
        assert attr.leading_indicator == "upstream_cx_overflow"
    _evidence_exists(sc, attr)
    # the older revision on the same object, and "the upstream is down", are both ruled out
    assert any("higher limit cannot cause" in r for r in attr.ruled_out)
    assert any("Ready" in r for r in attr.ruled_out)
    assert any("not the broken thing" in r for r in attr.ruled_out)
    assert blast.severity == SEV1 and "14.4x" in blast.severity_reason


def test_b_canary_is_named_not_the_service(slo):
    sc, attr, blast = run("B", True, slo)
    assert attr.status == ATTRIBUTED
    assert "canary" in attr.change.object_name or "canary" in attr.change.field
    assert blast.severity == SEV2
    assert blast.excluded_failures["canary-route"] == CASES["B"]["corrected"]["excluded"]["canary-route"]


@READINGS
def test_c_limiter_shedding(corrected, slo):
    sc, attr, blast = run("C", corrected, slo)
    assert attr.status == ATTRIBUTED and attr.mechanism.flag == "RL"
    assert attr.change.object_kind == "EnvoyFilter"
    assert blast.excluded_failures["mesh-local-rate-limit"] == CASES["C"]["excluded"]["mesh-local-rate-limit"]
    _evidence_exists(sc, attr)


@READINGS
def test_d_retry_is_amplifier_not_cause(corrected, slo):
    _, attr, blast = run("D", corrected, slo)
    assert attr.status == DECLINED and attr.kind == KIND_UPSTREAM
    assert attr.amplifier is not None and "retries" in attr.amplifier.field
    amp = blast.amplification
    assert amp.attempts_per_failed_request == pytest.approx(3)
    assert amp.load_amplification == pytest.approx(1.08, abs=0.005)
    assert amp.failed_attempt_rate == pytest.approx(CASES["D"]["corrected"]["failed_attempt_rate"], abs=5e-4)
    assert amp.internal_error_rate == pytest.approx(CASES["D"]["part1"]["internal_error_rate"])
    assert blast.user_visible_error_rate == pytest.approx(0.04)


@READINGS
def test_e_one_pod_is_sev2_with_pod_named(corrected, slo):
    sc, attr, blast = run("E", corrected, slo)
    assert blast.severity == SEV2
    assert attr.kind == KIND_WORKLOAD and attr.status == DECLINED
    pod = attr.workload
    assert pod and pod in sc.scenario_context.pods.get("payments-api", [])
    assert blast.pods == [pod] and blast.services == ["payments-api"]
    assert attr.change is None  # the service is not named as the cause


@READINGS
def test_f_emergency_change_is_attributed(corrected, slo):
    _, attr, _ = run("F", corrected, slo)
    assert attr.status == ATTRIBUTED
    assert attr.change.message.startswith("EMERGENCY-")
    assert any("higher limit cannot cause" in r for r in attr.ruled_out)


@READINGS
def test_g_insufficient_evidence_is_correlation_not_cause(corrected, slo):
    _, attr, _ = run("G", corrected, slo)
    assert attr.status == DECLINED
    assert attr.change is not None and "correlated with" in attr.summary
    assert any("log" in m for m in attr.missing_evidence)


@READINGS
def test_h_failed_rollback_is_found(corrected, slo):
    _, attr, blast = run("H", corrected, slo)
    assert attr.status == ATTRIBUTED
    assert attr.change.source == "platform" and attr.change.current_value == "0"
    assert blast.severity == SEV1


def test_rephrased_fault_changes_the_analysis(slo):
    """Section 13: rephrasing the fault must change the analysis (no hard-coded outcome)."""
    def as_ejection(ev):
        spans = [replace(s, attributes={**s.attributes, "response_flags": "UH"}) if s.response_flags == "UO" else s
                 for s in ev.spans]
        logs = [replace(ln, message=ln.message.replace("reset reason: overflow", "no healthy upstream"))
                for ln in ev.logs]
        return replace(ev, spans=spans, logs=logs)

    _, before, _ = run("A", False, slo)
    _, after, _ = run("A", False, slo, mutate=as_ejection)
    assert before.mechanism.flag == "UO" and before.status == ATTRIBUTED
    # logs and spans now say ejection while the counters still say overflow: no guess, ask a human
    assert after.status == DECLINED
    assert any("disagrees" in u for u in after.unresolved)


def test_unknown_flag_from_a_reader_is_rejected():
    with pytest.raises(ValueError):
        LogReading("LOG-X", "ZZ", "made up", "llm")


def test_no_evidence_means_no_cause(slo):
    def strip(ev):
        return replace(ev, logs=[], spans=[])

    sc = load_scenario("A", base=FIXTURES)
    t = sc.telemetry
    ind = compute_from_requests(t.observations, t.window, slo)
    attr = attribute(ind, [m for m in t.metrics if m.name.startswith("http_")], strip(sc.evidence),
                     sc.scenario_context, RulesLogInterpreter())
    assert attr.status == DECLINED and attr.change is None
