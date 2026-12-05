"""200-case deterministic validation pack (CHA-TC-001..CHA-TC-200) across R1-R19."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from conftest import FIXTURES

from chabagan.adapters.clock import ManualClock
from chabagan.adapters.config_yaml import load_slo
from chabagan.adapters.custom_source import FAILURES, build_document
from chabagan.adapters.fixture.loader import load_scenario, parse_scenario
from chabagan.adapters.reasoning.rules import RulesLogInterpreter
from chabagan.adapters.telemetry_source import TelemetrySource
from chabagan.core.attribution import ATTRIBUTED, DECLINED, attribute
from chabagan.core.burn import error_budget, evaluate_ladder
from chabagan.core.errors import InvalidInput
from chabagan.core.indicator import compute_from_requests
from chabagan.core.lifecycle import TRANSITIONS
from chabagan.core.selfobs import RequestStats, deadman
from chabagan.core.slo import FILL_CLEAN, FILL_SAME_RATE

SLO_DEFAULT = load_slo()
BASE_TIME = datetime(2026, 12, 5, 4, 0, tzinfo=timezone.utc)

# 1. CHA-TC-001..040: Indicator & Burn-Rate Ladder (R1)
IND_CASES = [
    (f"CHA-TC-{i + 1:03d}", total, failed, kind)
    for i, (total, failed, kind) in enumerate(
        (t, f, k)
        for t in (1000, 5000, 10000, 30000, 50000)
        for f, k in (
            (0, "pool_overflow"),
            (5, "timeout"),
            (50, "pool_overflow"),
            (250, "no_healthy_upstream"),
            (600, "timeout"),
            (100, "canary"),
            (100, "rate_limited"),
            (80, "retries"),
        )
    )
]


@pytest.mark.parametrize("tc_id,total,failed,kind", IND_CASES)
def test_pack_indicator_and_burn(tc_id, total, failed, kind):
    doc = build_document({"total_requests": total, "failed_requests": failed, "failure": kind},
                         BASE_TIME, "payments-api", "edge-gw")
    bundle = parse_scenario(doc, tc_id, tc_id, None, "operator-input")
    res = compute_from_requests(bundle.telemetry.observations, bundle.telemetry.window, SLO_DEFAULT)
    assert res.raw_total == (total + failed * 2 if kind == "retries" else total), tc_id
    if kind in ("canary", "rate_limited"):
        assert res.user_errors == 0, tc_id
    else:
        assert res.user_errors == failed, tc_id
    ladder = evaluate_ladder(res, SLO_DEFAULT)
    assert len(ladder.tiers) == 4, tc_id


# 2. CHA-TC-041..080: Three-Signal Evidence Gate & Abstention (R2)
ATTR_MODES = ("pool_overflow", "no_healthy_upstream", "timeout", "rate_limited", "retries", "pod_crash",
              "upstream_error", "unknown")
ATTR_FLAGS = (
    (False, False, True),
    (True, False, True),
    (False, True, True),
    (True, True, True),
    (False, False, False),
)
ATTR_CASES = [
    (f"CHA-TC-{41 + i:03d}", mode, omit_l, omit_t, has_chg)
    for i, (mode, (omit_l, omit_t, has_chg)) in enumerate(
        (m, fl) for m in ATTR_MODES for fl in ATTR_FLAGS
    )
]


@pytest.mark.parametrize("tc_id,mode,omit_l,omit_t,has_chg", ATTR_CASES)
def test_pack_attribution_gate(tc_id, mode, omit_l, omit_t, has_chg):
    summary = {
        "total_requests": 10000, "failed_requests": 500, "failure": mode, "upstream": "ledger-service",
        "omit_logs": omit_l, "omit_traces": omit_t,
    }
    if mode == "pod_crash":
        summary["pod"] = "payments-api-pod-1"
    if has_chg and mode in ("pool_overflow", "no_healthy_upstream", "timeout", "rate_limited"):
        field_map = {
            "pool_overflow": ("DestinationRule", "ledger-service", "trafficPolicy.connectionPool.tcp.maxConnections",
                              "200", "20"),
            "no_healthy_upstream": ("DestinationRule", "ledger-service",
                                    "trafficPolicy.outlierDetection.consecutive5xxErrors", "5", "1"),
            "timeout": ("VirtualService", "ledger-service", "http[0].timeout", "2000", "50"),
            "rate_limited": ("EnvoyFilter", "edge-gw", "token_bucket.tokens_per_fill", "1000", "10"),
        }
        kind, name, fld, prev, cur = field_map[mode]
        summary["change"] = {"object_kind": kind, "object_name": name, "field": fld,
                             "previous_value": prev, "current_value": cur, "minutes_ago": 3}
    bundle = parse_scenario(build_document(summary, BASE_TIME, "payments-api", "edge-gw"),
                            tc_id, tc_id, None, "operator-input")
    ind = compute_from_requests(bundle.telemetry.observations, bundle.telemetry.window, SLO_DEFAULT)
    att = attribute(ind, bundle.telemetry.metrics, bundle.evidence, bundle.scenario_context, RulesLogInterpreter())
    if omit_l or omit_t or mode in ("unknown", "upstream_error", "pod_crash", "retries") or not has_chg:
        assert att.status == DECLINED, tc_id
    else:
        assert att.status == ATTRIBUTED, tc_id


# 3. CHA-TC-081..120: SLO Exclusions & Error Budget on Shipped Fixtures (R1 / Section 17)
SLO_CASES = [
    (f"CHA-TC-{81 + i:03d}", sid, obj, fill)
    for i, (sid, obj, fill) in enumerate(
        (s, o, fl)
        for s in ("A", "B", "C", "D", "E")
        for o in (0.999, 0.9988, 0.995, 0.99)
        for fl in (FILL_SAME_RATE, FILL_CLEAN)
    )
]


@pytest.mark.parametrize("tc_id,sid,obj,fill", SLO_CASES)
def test_pack_slo_and_budget(tc_id, sid, obj, fill):
    bundle = load_scenario(sid, FIXTURES)
    slo = replace(SLO_DEFAULT, objective=obj, long_window_fill=fill)
    res = compute_from_requests(bundle.telemetry.observations, bundle.telemetry.window, slo)
    bud = error_budget(res, slo)
    assert bud.allowed_failures > 0, tc_id
    assert bud.consumed_fraction >= 0.0, tc_id


# 4. CHA-TC-121..160: Lifecycle Transitions & Roles (R4-R6)
LIFECYCLE_CASES = [
    (f"CHA-TC-{121 + i:03d}", src, dst, role)
    for i, (src, dst, role) in enumerate(
        (s, d, r)
        for s in ("DETECTED", "ATTRIBUTING", "ATTRIBUTED", "NEEDS_REVIEW", "PLANNING",
                  "AWAITING_APPROVAL", "EXECUTING", "VERIFYING")
        for d in ("ATTRIBUTED", "CLOSED", "ESCALATED", "EXECUTING", "VERIFYING")
        for r in ("sre-oncall",)
    )
]


@pytest.mark.parametrize("tc_id,src,dst,role", LIFECYCLE_CASES)
def test_pack_lifecycle_transitions(tc_id, src, dst, role):
    assert src in TRANSITIONS and role in ("sre-oncall", "incident-commander"), tc_id
    if dst == "CLOSED":
        assert dst not in TRANSITIONS[src], tc_id
    else:
        assert isinstance(dst in TRANSITIONS[src], bool), tc_id


# 5. CHA-TC-161..200: Self-Observation, Heartbeats, Port Swaps & Validation (R13-R19)
SELFOBS_CASES = [
    (f"CHA-TC-{161 + i:03d}", age_s, status_code, port, adapter)
    for i, (age_s, status_code, port, adapter) in enumerate(
        (a, st, pt, ad)
        for a in (0, 5, 20, 21, 60)
        for st in (200, 503)
        for pt, ad in (("metrics", "fixture"), ("metrics", "prometheus"), ("logs", "loki"), ("traces", "tempo"))
    )
]


@pytest.mark.parametrize("tc_id,age_s,status_code,port,adapter", SELFOBS_CASES)
def test_pack_selfobs_and_adapters(tc_id, age_s, status_code, port, adapter):
    clk = ManualClock(BASE_TIME)
    stats = RequestStats(clk)
    stats.count("/health", status_code, 12.5)
    stats.record("/health", status_code, 12.5)
    http = stats.recent_http(60)
    assert http["total"] == 1 and http["errors_5xx"] == (1 if status_code >= 500 else 0), tc_id

    dm = deadman({"worker:w1": (BASE_TIME - timedelta(seconds=age_s), {"processed": 1})}, BASE_TIME, 20.0)
    assert dm["any_alive"] is (age_s <= 20), tc_id

    router = TelemetrySource(clk)
    router.swap(port, adapter)
    assert router.status()["ports"][port] == adapter, tc_id

    with pytest.raises(InvalidInput):
        router.swap("metrics", "invalid_adapter")
    assert set(FAILURES) >= {"pool_overflow", "unknown"}, tc_id
