"""14C independent telemetry paths: the preferred path fails, the backup is used automatically, the
switch is recorded; if every path fails the analysis stops in read-only mode (Figure 7)."""
import threading
from datetime import datetime, timezone
from http.server import HTTPServer

import pytest
from conftest import FIXTURES
from test_port_contracts import Stub, _doc, _key

from chabagan.adapters.clock import ManualClock
from chabagan.adapters.config_yaml import load_slis
from chabagan.adapters.telemetry_source import TelemetrySource, load_telemetry_config
from chabagan.core.errors import InvalidInput
from chabagan.core.failover import FailoverQuery, PathsExhausted
from chabagan.core.pipeline import AnalysisSettings, run
from chabagan.core.telemetry import QueryResult

SLIS, LADDER = load_slis()
DEAD = "http://127.0.0.1:9"  # nothing listens on the discard port


def _source(metrics, traces="fixture", prometheus=DEAD, replica=DEAD):
    cfg = load_telemetry_config()
    cfg["ports"] = {"metrics": metrics, "logs": "fixture", "traces": traces, "changes": "fixture"}
    cfg["backends"] = {"prometheus": prometheus, "prometheus_replica": replica, "loki": DEAD, "tempo": DEAD}
    cfg["live_shift_file"] = "no-live-shift.json"
    cfg["timeout_seconds"] = 1
    return TelemetrySource(ManualClock(datetime(2026, 12, 3, tzinfo=timezone.utc)), FIXTURES, cfg)


@pytest.fixture(scope="module")
def baseline():
    return run(_source("fixture").load("I"), SLIS, LADDER, AnalysisSettings())


def test_dead_preferred_path_fails_over_to_the_backup_with_the_same_verdict(baseline):
    r = run(_source(["prometheus", "fixture"]).load("I"), SLIS, LADDER, AnalysisSettings())
    assert r["ended"] is None and _key(r) == _key(baseline)
    m = r["paths"]["metrics"]
    assert m["preferred"] == "prometheus" and m["failed_over"] and m["used"] == ["fixture"]
    assert m["events"][0]["from"] == "prometheus" and m["events"][0]["to"] == "fixture"
    assert m["events"][0]["calls"] >= 1 and len(m["events"]) == 1  # one switch, not one event per call
    assert r["stages"][0]["status"] == "degraded"
    assert any("served by backup path fixture" in d for d in r["degraded"])


def test_preferred_path_dying_mid_analysis_switches_once_and_keeps_going(baseline):
    doc = _doc("I")
    server = HTTPServer(("127.0.0.1", 0), type("S", (Stub,), {"doc": doc}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    src = _source(["prometheus", "prometheus_replica"], prometheus=url, replica=url)
    ports = src.load("I")
    primary = ports.metrics.paths[0][1]
    calls = {"n": 0}
    real_select = primary.select

    def dies_after_five(sel):  # the primary answers five queries, then its host goes away
        calls["n"] += 1
        if calls["n"] > 5:
            raise ConnectionRefusedError("primary Prometheus host down")
        return real_select(sel)

    primary.select = dies_after_five
    try:
        r = run(ports, SLIS, LADDER, AnalysisSettings())
    finally:
        server.shutdown()
    m = r["paths"]["metrics"]
    assert r["ended"] is None and _key(r) == _key(baseline)
    assert m["used"] == ["prometheus", "prometheus_replica"] and m["served"]["prometheus"] >= 5
    assert [(e["from"], e["to"]) for e in m["events"]] == [("prometheus", "prometheus_replica")]


def test_every_path_down_stops_the_analysis_read_only():
    r = run(_source(["prometheus", "prometheus_replica"]).load("I"), SLIS, LADDER, AnalysisSettings())
    assert r["ended"]["stage"] == "collect" and "read-only" in r["ended"]["reason"]
    assert all(s["status"] == "skipped" for s in r["stages"][1:])
    assert [e["to"] for e in r["paths"]["metrics"]["events"]] == ["prometheus_replica", None]


def test_traces_paths_down_degrade_but_do_not_stop(baseline):
    r = run(_source("fixture", traces=["tempo"]).load("I"), SLIS, LADDER, AnalysisSettings())
    assert r["ended"] is None and r["attribute"]["status"] == baseline["attribute"]["status"]
    assert any("traces backend unavailable" in d for d in r["degraded"])


def test_backup_results_carry_their_provenance():
    class Down:
        def select(self, sel):
            raise TimeoutError("primary timed out")

    class Up:
        def select(self, sel):
            return QueryResult("prometheus", sel, ("s",))

    f = FailoverQuery("metrics", [("a", Down()), ("b", Up())])
    assert f.select("up").note == "via backup path b"
    f.select("up")
    rec = f.record()
    assert rec["served"] == {"a": 0, "b": 2} and rec["events"][0]["calls"] == 2
    with pytest.raises(PathsExhausted):
        FailoverQuery("metrics", [("a", Down())]).select("up")


def test_config_rejects_unknown_or_repeated_paths():
    src = _source("fixture")
    with pytest.raises(InvalidInput):
        src.swap("metrics", "prometheus,influx")
    src.swap("metrics", "prometheus,fixture")
    assert src.ports["metrics"] == ["prometheus", "fixture"]
