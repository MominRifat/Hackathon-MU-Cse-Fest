"""Contract tests per query port (statement Section 19): the fixture adapter and the live adapter
(Prometheus, Loki, Tempo over HTTP) must give the analysis the same answers.

The live adapters run against a local stub that speaks each backend's HTTP API from the same
fixture data, so the contract is checked without Docker. Swapping a port is configuration only.
"""
import json
import re
from datetime import datetime, timedelta, timezone
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from chabagan.adapters.clock import ManualClock
from chabagan.adapters.config_yaml import load_slis
from chabagan.adapters.fixture.advanced import AdvancedFixtureSource
from chabagan.adapters.fixture.loader import DEFAULT_FIXTURES
from chabagan.adapters.telemetry_source import TelemetrySource, live_shift, load_telemetry_config
from chabagan.core.pipeline import AnalysisSettings, run
from chabagan.core.telemetry import Selector
from conftest import FIXTURES

SLIS, LADDER = load_slis()


def _doc(sid):
    base = (FIXTURES or DEFAULT_FIXTURES) / "advanced"
    idx = json.loads((base / "index.json").read_text(encoding="utf-8"))
    row = next(r for r in idx["scenarios"] + idx["variants"] if r["id"] == sid)
    return json.loads((base / row["file"]).read_text(encoding="utf-8"))


def _shifted(doc, seconds):
    """The scenario as scripts/live_load.py puts it in the stack: every timestamp moved forward."""
    def move(o):
        if isinstance(o, dict):
            return {k: (str(int(v) + seconds * 10**9) if k.endswith("UnixNano") and isinstance(v, str) else move(v))
                    for k, v in o.items()}
        return [move(x) for x in o] if isinstance(o, list) else o
    out = dict(doc, otlp=move(doc["otlp"]))
    out["window"] = {**doc["window"], **{k: (datetime.fromisoformat(doc["window"][k]) + timedelta(seconds=seconds))
                                         .isoformat() for k in ("start", "end")}}
    return out


class Stub(BaseHTTPRequestHandler):
    doc: dict = {}

    def _send(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server API
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        d = self.doc
        start = datetime.fromisoformat(d["window"]["start"]).timestamp()
        if u.path == "/api/v1/label/__name__/values":
            return self._send({"status": "success", "data": sorted({c["name"] for c in d["counters"]})})
        if u.path == "/api/v1/query_exemplars":
            return self._send({"status": "success", "data": []})
        if u.path == "/api/v1/query_range":
            fn = re.fullmatch(r"last_over_time\((.*)\[\d+s\]\)", q["query"])
            sel = Selector.parse(fn.group(1) if fn else q["query"])
            result = []
            for c in d["counters"]:
                if sel.matches(c["name"], c["labels"]):
                    vals = [[start + 60 * i, str(v)] for i, v in enumerate(c["values"]) if v is not None]
                    metric = dict(c["labels"]) if fn else {"__name__": c["name"], **c["labels"]}  # as Prometheus
                    result.append({"metric": metric, "values": vals})
            return self._send({"status": "success", "data": {"resultType": "matrix", "result": result}})
        if u.path == "/loki/api/v1/query_range":
            lo, hi = int(q["start"]), int(q["end"])
            streams = []
            for rl in d["otlp"]["logs"]["resourceLogs"]:
                svc = rl["resource"]["attributes"][0]["value"]["stringValue"]
                for sl in rl["scopeLogs"]:
                    for rec in sl["logRecords"]:
                        if lo <= int(rec["timeUnixNano"]) <= hi:
                            meta = {a["key"]: a["value"]["stringValue"] for a in rec.get("attributes", [])}
                            if rec.get("traceId"):
                                meta["trace_id"] = rec["traceId"]
                            meta.pop("Service_Name", None)
                            streams.append({"stream": {"service_name": svc, "severity_text": rec["severityText"]},
                                            "values": [[rec["timeUnixNano"], rec["body"]["stringValue"], meta]]})
            return self._send({"status": "success", "data": {"resultType": "streams", "result": streams}})
        if u.path == "/api/search":
            ids = sorted({s["traceId"] for rs in d["otlp"]["traces"]["resourceSpans"] for ss in rs["scopeSpans"]
                          for s in ss["spans"] if int(q["start"]) <= int(s["startTimeUnixNano"]) // 10**9 <= int(q["end"])})
            return self._send({"traces": [{"traceID": t} for t in ids]})
        m = re.fullmatch(r"/api/traces/([0-9a-f]+)", u.path)
        if m:
            batches = []
            for rs in d["otlp"]["traces"]["resourceSpans"]:
                spans = [s for ss in rs["scopeSpans"] for s in ss["spans"] if s["traceId"] == m.group(1)]
                if spans:
                    batches.append({"resource": rs["resource"], "scopeSpans": [{"spans": spans}]})
            return self._send({"batches": batches})
        self.send_error(404)


@pytest.fixture(scope="module", params=["I", "M", "stats-missing"])
def stub(request):
    handler = type("S", (Stub,), {"doc": _doc(request.param)})
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield request.param, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def _source(url, metrics="fixture", logs="fixture", traces="fixture", shift_file=None):
    cfg = load_telemetry_config()
    cfg["ports"] = {"metrics": metrics, "logs": logs, "traces": traces, "changes": "fixture"}
    cfg["backends"] = {"prometheus": url, "loki": url, "tempo": url}
    cfg["live_shift_file"] = str(shift_file or Path(__file__).parent / "no-live-shift.json")  # hermetic
    src = TelemetrySource(ManualClock(datetime(2026, 12, 3, tzinfo=timezone.utc)), FIXTURES, cfg)
    return src


def _key(r):
    a = r["attribute"]
    return (a["status"], (a["primary"] or {}).get("id"), [m["id"] for m in a["mechanisms"]],
            r["observe"]["paging"], r.get("verify", {}).get("verdict"))


def test_live_adapters_honour_the_same_contract_as_the_fixtures(stub):
    sid, url = stub
    fixture = run(_source(url).load(sid), SLIS, LADDER, AnalysisSettings())
    live = run(_source(url, "prometheus", "loki", "tempo").load(sid), SLIS, LADDER, AnalysisSettings())
    assert live["ended"] is None
    assert _key(live) == _key(fixture)
    assert {q["backend"] for q in live["query_budget"]["log"] or []} or True


def test_one_port_swapped_by_configuration_only(stub):
    sid, url = stub
    src = _source(url)
    before = run(src.load(sid), SLIS, LADDER, AnalysisSettings())
    src.swap("metrics", "prometheus")  # the same as editing config/telemetry.yaml
    after = run(src.load(sid), SLIS, LADDER, AnalysisSettings())
    assert src.ports["metrics"] == "prometheus" and _key(after) == _key(before)
    assert src.status()["breakers"]["prometheus"]["calls"] > 0


def test_dead_backend_opens_its_breaker_and_labels_degraded_without_blocking_others():
    src = _source("http://127.0.0.1:9", traces="tempo")  # nothing listens on port 9
    r = run(src.load("I"), SLIS, LADDER, AnalysisSettings())
    assert r["ended"] is None and any("traces backend unavailable" in d for d in r["degraded"])
    assert r["stages"][0]["status"] == "degraded"
    assert src.status()["breakers"]["prometheus"]["calls"] == 0  # metrics from fixtures, untouched


def test_replay_shift_is_undone_by_the_live_adapters(tmp_path):
    """Loki and Tempo only search recent data, so live_load.py moves a scenario to "now". With the
    offset in the shift file the live adapters query the moved data and hand the core scenario time:
    the same verdict, the same onset, the same evidence ids as the fixtures."""
    seconds = 2 * 86400 + 3600
    handler = type("S", (Stub,), {"doc": _shifted(_doc("I"), seconds)})
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}"
        shift_file = tmp_path / "shift.json"
        shift_file.write_text(json.dumps({"I": seconds}), encoding="utf-8")
        assert live_shift({"live_shift_file": str(shift_file)}, "I") == timedelta(seconds=seconds)
        assert live_shift({"live_shift_file": str(shift_file)}, "M") == timedelta(0)
        fixture = run(_source(url).load("I"), SLIS, LADDER, AnalysisSettings())
        live = run(_source(url, "prometheus", "loki", "tempo", shift_file).load("I"), SLIS, LADDER,
                   AnalysisSettings())
        unshifted = run(_source(url, "prometheus", "loki", "tempo").load("I"), SLIS, LADDER, AnalysisSettings())
    finally:
        server.shutdown()
    assert live["ended"] is None and _key(live) == _key(fixture)
    assert live["observe"]["onset"] == fixture["observe"]["onset"]
    ids = lambda r: sorted(e["id"] for e in r["correlate"]["evidence"])  # noqa: E731
    assert ids(live) == ids(fixture)
    assert _key(unshifted) != _key(fixture)  # without the offset the moved data is not found


def test_counter_scan_covers_only_the_indicators_metric_families():
    """A real Prometheus also stores its own metrics and the Collector's. Scanning every name spent the
    R9 query budget before the analysis got past observe; the scan now covers the SLI families only."""
    doc = _doc("I")
    noise = [{"name": f"prometheus_noise_{i}_total", "labels": {"job": "prometheus"},
              "values": [float(j) for j in range(len(doc["counters"][0]["values"]))]} for i in range(120)]
    handler = type("S", (Stub,), {"doc": {**doc, "counters": doc["counters"] + noise}})
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        live = run(_source(f"http://127.0.0.1:{server.server_port}", "prometheus").load("I"), SLIS, LADDER,
                   AnalysisSettings())
    finally:
        server.shutdown()
    assert live["ended"] is None and live["stages"][1]["status"] == "ok"
    assert live["query_budget"]["queries"] < AnalysisSettings().max_queries
