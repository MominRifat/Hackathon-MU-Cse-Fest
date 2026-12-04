"""14B: the metrics behind the live dashboard, and the dashboard and alert rules that read them.

The per-service numbers must be the ones the platform decided on, the platform's own exclusions must be
counted and not silent, and a dashboard panel or an alert rule must not refer to a metric that is not
exported (a panel that shows "no data" for ever looks the same as a healthy one).
"""
import json
import re
from pathlib import Path

import pytest
import yaml
from conftest import FIXTURES
from fastapi.testclient import TestClient

from chabagan.adapters.api.app import create_app
from chabagan.adapters.clock import ManualClock
from chabagan.bootstrap import build
from chabagan.core.errors import RecentHumanChange
from chabagan.core.metrics import LATENCY_BUCKETS

ROOT = Path(__file__).resolve().parent.parent
SRE = ("nadia.rahman", "sre-oncall")
IC = ("imran.k", "incident-commander")
SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*)\})? (-?[0-9.e+-]+|NaN)$')
LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("CHABAGAN_GITOPS_DIR", str(tmp_path / "gitops"))
    monkeypatch.setenv("CHABAGAN_NOTIFY_FILE", str(tmp_path / "notifications.jsonl"))
    monkeypatch.setenv("CHABAGAN_WORKER", "external")


def platform(sid="A"):
    probe = build(db_path=":memory:", corrected=False, fixtures=FIXTURES)
    p = build(db_path=":memory:", corrected=False, fixtures=FIXTURES,
              clock=ManualClock(probe.scenarios.load(sid).context.decision_time))
    p.runtime.setdefault("meta", {})["metrics_cache_seconds"] = 0  # every scrape reads the store
    return p, TestClient(create_app(p))


def scrape(c):
    """Parse the exposition strictly: {name: [(labels, value)]}, and the declared type of every family."""
    text = c.get("/metrics").text
    samples, types = {}, {}
    for line in text.strip().split("\n"):
        if line.startswith("# TYPE "):
            _, _, name, kind = line.split(" ")
            assert name not in types, f"{name} declared twice (Prometheus rejects the scrape)"
            types[name] = kind
            continue
        if line.startswith("#"):
            continue
        m = SAMPLE.match(line)
        assert m, f"not a valid sample line: {line!r}"
        samples.setdefault(m.group(1), []).append((dict(LABEL.findall(m.group(3) or "")), float(m.group(4))))
    return samples, types


def one(samples, metric, **labels):
    rows = [v for lab, v in samples.get(metric, []) if all(lab.get(k) == str(x) for k, x in labels.items())]
    assert len(rows) == 1, f"{metric}{labels}: {len(rows)} samples"
    return rows[0]


def test_per_service_numbers_are_the_ones_the_incident_was_decided_on():
    p, c = platform("B")
    iid = p.service.open_incident("B")
    ind = p.service.get(iid)["indicator"]
    bad, total = ind["requests_path"]["user_visible"]
    m, _ = scrape(c)
    assert one(m, "chabagan_sli_user_visible_error_ratio", service="payments-api") == pytest.approx(bad / total)
    assert one(m, "chabagan_sli_request_rate", service="payments-api") == pytest.approx(total / 300)
    for t in ind["burn"]["tiers"]:  # every tier, both windows, with the range it stands for
        for which in ("long", "short"):
            assert one(m, "chabagan_sli_burn_rate", service="payments-api", tier=t["tier"], window=which) == \
                pytest.approx(t[which])
    assert {lab["range"] for lab, _ in m["chabagan_sli_burn_rate"] if lab["tier"] == "1"} == {"1h", "5m"}
    assert one(m, "chabagan_sli_error_budget_remaining_ratio", service="payments-api") == \
        pytest.approx(1 - ind["budget"]["consumed_fraction"])
    for e in ind["exclusions"]:  # the count removed by each rule, including the rules that removed nothing
        assert one(m, "chabagan_sli_excluded_observations", service="payments-api", rule=e["rule"]) == \
            e["removed_requests"]
    assert one(m, "chabagan_sli_excluded_observations", service="payments-api", rule="canary-route") == 4080
    assert one(m, "chabagan_sli_source_info", service="payments-api", incident=iid, state="as-detected") == 1
    # both services have an objective whether or not they have an incident
    assert one(m, "chabagan_sli_objective", service="chabagan-api") == 0.995


def test_page_burn_clears_on_the_verified_value_and_actions_are_counted_by_outcome():
    p, c = platform("A")
    iid = p.service.open_incident("A")
    m, _ = scrape(c)
    assert one(m, "chabagan_sli_burn_rate", service="payments-api", tier=1, window="long") >= 14.4
    assert one(m, "chabagan_actions_total", outcome="executed") == 0  # present as 0, not absent

    p.service.confirm_attribution(iid, *SRE)
    p.service.plan(iid)
    step = p.service.get(iid)["plan"]["steps"][0]
    key = step["idempotency_key"]
    with pytest.raises(RecentHumanChange):  # a human changed it minutes ago: refused without approval
        p.service.execute(iid, key, "chabagan-agent", "platform")
    m, _ = scrape(c)
    assert one(m, "chabagan_actions_total", outcome="refused") >= 1
    # status alone does not clear the alert: still burning until a verification says otherwise
    assert one(m, "chabagan_sli_burn_rate", service="payments-api", tier=1, window="short") >= 14.4

    p.service.decide_approval(iid, key, *IC)
    p.service.execute(iid, key, *IC)
    assert p.service.execute(iid, key, *IC)["replayed"] is True
    m, _ = scrape(c)
    assert one(m, "chabagan_actions_total", action=step["action"], outcome="executed") == 1
    assert one(m, "chabagan_actions_total", action=step["action"], outcome="replayed") == 1
    assert one(m, "chabagan_sli_burn_rate", service="payments-api", tier=1, window="long") >= 14.4

    ver = p.service.verify(iid)
    assert ver["recovered"]
    m, _ = scrape(c)
    after = (1 - ver["sli_after"]) / (1 - ver["objective"])
    for which in ("long", "short"):
        assert one(m, "chabagan_sli_burn_rate", service="payments-api", tier=1, window=which) == \
            pytest.approx(after)
    assert after < 14.4
    assert one(m, "chabagan_sli_user_visible_error_ratio", service="payments-api") == \
        pytest.approx(1 - ver["sli_after"])
    assert one(m, "chabagan_sli_error_budget_remaining_ratio", service="payments-api") == \
        pytest.approx(1 - ver["budget_consumed"])
    assert one(m, "chabagan_sli_source_info", service="payments-api", state="verified-after-remediation") == 1
    hist = [h["type"] for h in p.service.history(iid)]
    assert hist.count("action_executed") == 1 and hist.count("action_replayed") == 1


def test_own_requests_are_counted_and_every_exclusion_is_visible():
    p, c = platform()
    for _ in range(3):
        c.get("/scenarios")
    c.get("/health")
    c.get("/ready")
    c.get("/meta")
    c.get("/incidents/INC-404")  # a 404 is the caller's error: good for availability
    p.fault = {"route_prefix": "/scenarios", "every": 1, "status": 500}  # a declared defect, as in 14A
    c.get("/scenarios")
    p.fault = None
    c.get("/metrics")
    m, types = scrape(c)
    assert one(m, "chabagan_sli_events_total", service="chabagan-api", outcome="good") == 4
    assert one(m, "chabagan_sli_events_total", service="chabagan-api", outcome="bad") == 1
    assert one(m, "chabagan_sli_excluded_total", rule="health-probe") == 2
    assert one(m, "chabagan_sli_excluded_total", rule="operator-console-and-meta") == 1
    assert one(m, "chabagan_sli_excluded_total", rule="metrics-scrape") == 1  # this scrape is counted next time
    assert one(m, "chabagan_http_requests_total", route="GET /scenarios", **{"class": "5xx"}) == 1
    # the histogram is cumulative, covers exactly the indicator's requests, and ends at +Inf == count
    buckets = sorted(((float(lab["le"]), v) for lab, v in m["chabagan_http_request_duration_seconds_bucket"]))
    assert [le for le, _ in buckets] == [*LATENCY_BUCKETS, float("inf")]
    assert all(a[1] <= b[1] for a, b in zip(buckets, buckets[1:], strict=False))
    assert buckets[-1][1] == one(m, "chabagan_http_request_duration_seconds_count") == 5
    assert types["chabagan_http_request_duration_seconds"] == "histogram"
    assert types["chabagan_sli_events_total"] == "counter" and types["chabagan_sli_burn_rate"] == "gauge" \
        if "chabagan_sli_burn_rate" in types else True


def test_worker_and_queue_state_come_from_the_shared_store():
    p, c = platform()
    m, _ = scrape(c)
    assert one(m, "chabagan_outbox_depth") == 0 and "chabagan_worker_alive" not in m  # no worker has ever run
    w = p.make_worker("w1")
    w.run_once()
    m, _ = scrape(c)
    assert one(m, "chabagan_worker_alive", name="worker:w1") == 1
    p.clock.advance(seconds=45)  # the worker stops: the same threshold as alert (2)
    m, _ = scrape(c)
    assert one(m, "chabagan_worker_alive", name="worker:w1") == 0
    assert one(m, "chabagan_worker_heartbeat_age_seconds", name="worker:w1") == 45
    for rule in ("indicator-page-burn", "worker-stalled-or-queue-age", "self-heal-reverted-platform-action"):
        assert one(m, "chabagan_alert_firing", alert=rule) in (0, 1)


def _metric_names(expr: str) -> set[str]:
    return set(re.findall(r'\b(chabagan_[a-z0-9_]+|slo:[a-z_]+)\b', expr))


def test_dashboard_and_alert_rules_only_use_metrics_that_exist():
    p, c = platform("A")
    p.service.open_incident("A")
    p.make_worker("w1").run_once()
    c.get("/scenarios")
    c.get("/health")
    m, _ = scrape(c)
    exported = set(m) | {n[:-len("_bucket")] for n in m if n.endswith("_bucket")}

    rules = yaml.safe_load((ROOT / "config/prometheus/platform-rules.yaml").read_text(encoding="utf-8"))
    all_rules = [r for g in rules["groups"] for r in g["rules"]]
    recorded = {r["record"] for r in all_rules if "record" in r}
    alerts = {r["alert"]: r for r in all_rules if "alert" in r}
    # the three alerts of 14B, each with a condition; the comments in the file state window and recovery
    for name in ("ChabaganIndicatorPageBurn", "ChabaganWorkerStalledOrQueueOld",
                 "ChabaganSelfHealRevertedPlatformAction"):
        assert alerts[name]["expr"].strip() and alerts[name]["labels"]["severity"] == "page"
    for r in all_rules:
        missing = _metric_names(r["expr"]) - exported - recorded
        assert not missing, f"rule {r.get('alert') or r.get('record')} uses unknown metrics {missing}"

    dash = json.loads((ROOT / "deploy/observability/grafana/dashboards/chabagan-ops.json").read_text("utf-8"))
    panels = [x for x in dash["panels"] if x["type"] != "row"]
    titles = " | ".join(x["title"] for x in panels).lower()
    for needed in ("request rate", "error rate", "burn rate", "budget remaining", "excluded", "worker alive",
                   "queue depth", "actions succeeded", "actions failed", "latency"):
        assert needed in titles, f"the dashboard has no panel for {needed}"
    for x in panels:
        for t in x["targets"]:
            missing = _metric_names(t["expr"]) - exported - recorded
            assert not missing, f"panel {x['title']!r} uses unknown metrics {missing}"
