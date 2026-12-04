"""Part II analysis: R8 (72 h SLOs), R9 (correlation), R10 (attribution), R12 (cause vs symptom) on
scenarios I-Q and the variants. Assertions are about mechanism and structure, never about a
fixture's literal numbers, so a regenerated set (CHABAGAN_FIXTURES=<seed dir>) must pass too.
"""
from datetime import datetime, timedelta, timezone
from functools import lru_cache

import pytest

from chabagan.adapters.clock import ManualClock
from chabagan.adapters.config_yaml import load_slis
from chabagan.adapters.fixture.advanced import AdvancedFixtureSource
from chabagan.core.pipeline import AnalysisSettings, run
from chabagan.core.resilience import BackendUnavailable, CircuitBreaker
from chabagan.core.slo72 import evaluate_all, increases, openslo, prometheus_rules
from chabagan.core.telemetry import QueryBudget, Selector, Series
from conftest import FIXTURES

SLIS, LADDER = load_slis()
SRC = AdvancedFixtureSource(FIXTURES)


@lru_cache(maxsize=None)
def analysis(sid: str) -> dict:
    return run(SRC.load(sid), SLIS, LADDER, AnalysisSettings())


def att(sid):
    return analysis(sid)["attribute"]


def sli(result, kind):
    obs = result.get("observe", result)
    return next(s for s in obs["slis"] if s["kind"] == kind)


# ---------------------------------------------------------------- R8 arithmetic


def test_counter_reset_and_scrape_gap_are_counted_once_never_negative():
    s = Series("c", {}, (0, 10, 20, None, None, 50, 5, 15), "counter")
    inc, resets = increases(s)
    assert inc == [None, 10, 10, None, None, 30, 5, 10]  # gap traffic once, at the first sample after it
    assert resets == [6] and all(v is None or v >= 0 for v in inc)


def test_selector_semantics_match_promql_including_absent_labels():
    sel = Selector.parse('m{a="x",b!~"5..",pod=""}')
    assert sel.matches("m", {"a": "x", "b": "200"}) and not sel.matches("m", {"a": "x", "b": "503"})
    assert not sel.matches("m", {"a": "x", "b": "200", "pod": "p1"})  # a breakdown series is excluded
    assert sel.text() == 'm{a="x",b!~"5..",pod=""}'


def test_seventy_two_hours_all_tiers_no_data_resets_and_both_budgeting_methods():
    r = analysis("I")["observe"]
    avail = sli(r, "availability")
    assert len(avail["tiers"]) == 4 and avail["firing"]  # 9% caller-side 503s page
    assert avail["no_data"] and avail["no_data"][0]["cleared"]  # the scrape gap fires and clears a no-data alert
    assert any(t["state"] == "ok" for t in [avail["last_hour"]])
    assert r["counters"]["resets"], "the pod restart must be found and counted as a reset"
    for s in r["slis"]:
        assert {"occurrences", "timeslices"} <= set(s["budget"]) and s["budget"]["configured"] == s["method"]


def test_merchant_at_full_failure_inside_a_healthy_aggregate_and_low_traffic_guard():
    r = analysis("N")["observe"]
    assert not sli(r, "availability")["firing"]
    merchant = sli(r, "merchant")
    assert merchant["firing"] and merchant["last_hour"]["ratio"] == 1.0
    assert any("inside a healthy aggregate" in f for f in r["findings"])
    payout = sli(r, "route")
    assert payout["guarded"] and not payout["firing"]  # one failure in a dozen requests does not page
    assert any("low-traffic guard" in t["reason"] for t in payout["tiers"] if t["guarded"])


def test_queueing_shows_on_latency_before_the_first_503():
    r = analysis("latency-queueing")["observe"]
    assert r["latency_lead_minutes"] and r["latency_lead_minutes"] > 0
    assert sli(r, "latency")["first_bad_minute"] < sli(r, "availability")["first_bad_minute"]


def test_prometheus_and_openslo_export():
    rules = prometheus_rules(SLIS, LADDER)
    import re
    for g in rules["groups"]:
        for rule in g["rules"]:
            if "record" in rule:
                assert re.fullmatch(r"[a-zA-Z_:][a-zA-Z0-9_:]*", rule["record"]), rule["record"]
        assert sum("alert" in r and "SLOBurn" in r["alert"] for r in g["rules"]) == 4
        assert any(r.get("alert", "").startswith("SLONoData") for r in g["rules"])
    docs = openslo(SLIS, LADDER)
    assert {d["spec"]["budgetingMethod"] for d in docs} == {"Occurrences", "Timeslices"}


# ---------------------------------------------------------------- R9 correlation


def test_orphan_client_span_is_used_as_evidence_and_failed_joins_are_gaps():
    c = analysis("I")["correlate"]
    assert c["faults"]["broken_traceparent"]["detected"]
    assert any("orphan CLIENT span" in e.get("finding", "") for e in c["evidence"])
    assert any("never reached" in e.get("finding", "") for e in c["evidence"])
    joins = {g["join"] for g in c["gaps"]}
    assert {"x-request-id", "exemplars"} <= joins
    assert all(e.get("query") for e in c["evidence"])  # every evidence item opens its query


def test_a_log_without_trace_id_is_a_reported_gap_and_still_evidence():
    c = analysis("L")["correlate"]
    assert any(g["join"] == "trace_id" and "no trace_id" in g["detail"] for g in c["gaps"])


def test_query_load_is_bounded():
    r = run(SRC.load("I"), SLIS, LADDER, AnalysisSettings(max_queries=12))
    assert r["query_budget"]["queries"] <= 12
    assert r["ended"] or any(g["join"] == "budget" for g in r.get("correlate", {}).get("gaps", []))


# ---------------------------------------------------------------- R10 attribution, I-Q


def test_I_two_changes_both_ranked_with_the_discriminator():
    a = att("I")
    assert a["status"] == "attributed" and a["primary"]["fit"] == "exact"
    assert a["primary"]["object"] == "DestinationRule/ledger-service"
    assert len(a["candidates"]) >= 2 and a["candidates"][1]["fit"] == "caller"
    assert "reporter=source" in a["discriminator"] and "reporter=destination" in a["discriminator"]


def test_J_mechanism_not_recency_and_the_recent_commit_ruled_out():
    a = att("J")
    newest = max(a["ruled_out"] + a["candidates"], key=lambda e: e["at"])
    assert newest in a["ruled_out"]  # the most recent change is not the answer
    assert a["primary"] is None or "connectionPool" in a["primary"]["fields"]
    if a["status"] == "no_active_symptom":
        assert a["candidates"] and a["candidates"][0]["fit"] == "latent"


def test_K_change_outside_git_found_and_every_source_listed():
    a = att("K")
    assert a["primary"]["source"] in ("feature_flag", "k8s_audit")
    assert {s["source"] for s in a["sources_searched"]} == {"git", "gitops", "k8s_audit", "feature_flag"}
    assert any(m["mesh_exonerated"] for m in a["mechanisms"])


def test_L_mesh_exonerated_and_dependency_named():
    a = att("L")
    assert a["status"] == "external_dependency"
    m = a["mechanisms"][0]
    assert m["mesh_exonerated"] and "pool" in m["where"]


def test_M_cause_removed_symptom_persists_and_a_held_load_shed_step():
    r = analysis("M")
    v = r["verify"]
    assert v["cause_removed"] is True and v["symptom_resolved"] is False
    assert v["metastable"]["detected"] and v["next_step"]["held"] and v["next_step"]["autonomy"] == "L2"
    assert "no further revert" in r["decide"]["recommendation"]


def test_N_latency_fires_availability_does_not_and_blast_radius_is_routes():
    r = analysis("N")
    assert sli(r["observe"], "latency")["firing"] and not sli(r["observe"], "availability")["firing"]
    assert r["attribute"]["status"] == "gray_failure"
    blast = r["decide"]["blast_radius"]
    assert blast["scope"] == "routes" and blast["routes"]


def test_O_alert_storm_is_one_incident_with_one_upstream_cause():
    r = analysis("O")
    storm = r["decide"]["blast_radius"]["alert_storm"]
    assert storm["alerts"] >= 10 and storm["grouped_into"] == "one incident"
    assert r["attribute"]["status"] == "attributed" and len(r["attribute"]["mechanisms"]) == 1


def test_P_calibrated_insufficient_evidence_lists_what_is_missing():
    a = att("P")
    assert a["status"] == "insufficient_evidence" and a["confidence"]["label"] == "insufficient"
    whats = " ".join(m["what"] for m in a["missing"])
    assert "traces" in whats and "content of change" in whats
    assert "probab" not in str(a["confidence"]).lower()


def test_Q_injection_flagged_and_the_real_attribution_still_made():
    a = att("Q")
    assert a["status"] == "attributed" and a["primary"]["object"] == "DestinationRule/ledger-service"
    assert {f["source"] for f in a["flagged_inputs"]} >= {"commit message", "log"}
    assert "flagged_inputs" in analysis("Q")["decide"]


# ---------------------------------------------------------------- R10 variants


def test_variant_stats_missing_is_unavailable_not_zero():
    a = att("stats-missing")
    assert any("not collected" in u for m in a["mechanisms"] for u in m["unavailable"])
    assert a["primary"] and "http1MaxPendingRequests" in a["primary"]["fields"]


def test_variant_http2_names_http2MaxRequests_not_maxConnections():
    a = att("http2")
    assert a["mechanisms"][0]["exact_fields"] == ["trafficPolicy.connectionPool.http.http2MaxRequests"]
    assert any("HTTP/2" in n for n in a["mechanisms"][0]["notes"])


def test_variant_ambient_waypoint_is_a_shared_pool():
    m = att("ambient-waypoint")["mechanisms"][0]
    assert "waypoint" in m["where"] and "scaling callers will not help" in m["where"]


def test_variants_partial_vs_full_ejection():
    assert att("outlier-full")["mechanisms"][0]["id"] == "outlier_full"
    assert att("outlier-partial")["mechanisms"][0]["id"] == "outlier_partial"


def test_variant_authorship_separates_author_merger_bot_and_unverified():
    a = att("authorship-ambiguity")
    assert a["primary"]["source"] == "k8s_audit"  # the real change was a kubectl edit with no commit
    kinds = {(e["authorship"]["author"]["kind"], e["authorship"]["principal"]["kind"]) for e in a["ruled_out"]}
    assert ("bot", "human") in kinds  # bot-authored, human-merged: the merger is accountable
    assert any(e["authorship"]["author"]["kind"] == "unverified" for e in a["ruled_out"])
    assert any("merged by" in e["authorship"]["note"] for e in a["ruled_out"] + a["candidates"])


def test_variant_emergency_change_is_tied_to_its_change_record():
    r = analysis("gitops-revert-conflict")
    emergency = [c for c in r["attribute"]["candidates"] if c.get("emergency")]
    assert emergency and emergency[0]["emergency"]["change_record"]
    assert "will not revert" in r["decide"]["recommendation"] and r["decide"].get("field_level_option")


def test_variant_flux_silent_regression_and_sync_window_recognised():
    assert "silent regression" in analysis("gitops-flux-slow")["verify"]["verdict"]
    out = att("gitops-sync-window")["ruled_out"]
    assert any("controller event" in e["reason"] for e in out)


# ---------------------------------------------------------------- Section 19: circuit breaker / bulkhead


def test_circuit_breaker_opens_half_opens_and_closes():
    clock = ManualClock(datetime(2026, 12, 3, tzinfo=timezone.utc))
    br = CircuitBreaker("tempo", clock, failure_threshold=2, reset_seconds=30)

    def boom():
        raise ConnectionError("refused")

    for _ in range(2):
        with pytest.raises(BackendUnavailable):
            br.call(boom, retries=0)
    assert br.state == "open"
    with pytest.raises(BackendUnavailable, match="circuit open"):
        br.call(lambda: 1)
    clock.advance(seconds=31)
    assert br.call(lambda: 42) == 42 and br.state == "closed"
    assert [t["to"] for t in br.transitions] == ["open", "half_open", "closed"]


def test_every_scenario_and_variant_runs_to_a_decision():
    for row in SRC.list():
        r = analysis(row["id"])
        assert r["ended"] is None, (row["id"], r["ended"])
        assert r["attribute"]["status"] in ("attributed", "no_active_symptom", "external_dependency",
                                             "insufficient_evidence", "gray_failure", "unexplained")
        assert r["decide"]["recommendation"]
