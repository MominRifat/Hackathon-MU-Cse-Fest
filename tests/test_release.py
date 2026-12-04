"""14A: a rolling release of the platform's own application, and its rollback through the R5 path.

The deployer and the platform's own telemetry are in-memory fakes here (scripts/release_demo.py runs
the same flow on real processes); everything else is the production wiring: the release is a stream in
the event store, each step is an outbox message handled by the worker, and a halted release becomes an
ordinary incident whose roll_back is executed by IncidentService.execute.
"""
from datetime import datetime, timedelta, timezone

import pytest

from chabagan.adapters.clock import ManualClock
from chabagan.bootstrap import attach_releases, build
from chabagan.core.errors import ApprovalRequired, InvalidTransition, RecentHumanChange, VerificationPending
from chabagan.core.release import COMPLETED, FAILED, HALTED, IMAGE_FIELD, ROLLED_BACK, ReleaseSettings

SRE = ("nadia.rahman", "sre-oncall")
IC = ("imran.k", "incident-commander")
T0 = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)


class FakeDeployer:
    def __init__(self, fail_on=None):
        self.v = {"api-1": "v1", "api-2": "v1"}
        self.calls, self.fail_on = [], fail_on

    def instances(self):
        return [{"name": n, "url": f"http://{n}", "version": v} for n, v in self.v.items()]

    def set_version(self, instance, version):
        self.calls.append((instance, version))
        if self.fail_on == (instance, version):
            raise TimeoutError(f"{instance} not ready on {version}")
        self.v[instance] = version


class FakeTelemetry:
    """Two requests per second per instance; the bad version fails every second /scenarios request."""

    def __init__(self, deployer, clock, bad="v2", rate=1):
        self.d, self.clock, self.bad, self.rate = deployer, clock, bad, rate

    def sample(self, since):
        secs = int((self.clock.now() - since).total_seconds())
        reqs, logs = [], []
        for t in range(1, secs * self.rate + 1):
            at = (since + timedelta(seconds=t / self.rate)).isoformat()
            for inst in self.d.instances():
                for k, route in enumerate(("/scenarios", "/incidents")):
                    fail = inst["version"] == self.bad and route == "/scenarios" and t % 2 == 0
                    reqs.append({"id": f"{inst['name']}-{t}-{k}", "at": at, "route": route,
                                 "status": 500 if fail else 200, "ms": 5.0, "version": inst["version"],
                                 "instance": inst["name"]})
                    if fail:
                        logs.append({"at": at, "level": "error", "message": f"request failed status=500 "
                                     f"route={route} image=chabagan-api:{inst['version']} instance={inst['name']}"})
        return {"requests": reqs, "logs": logs}


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("CHABAGAN_GITOPS_DIR", str(tmp_path / "gitops"))
    monkeypatch.setenv("CHABAGAN_NOTIFY_FILE", str(tmp_path / "notifications.jsonl"))
    monkeypatch.setenv("CHABAGAN_WORKER", "external")
    monkeypatch.delenv("CHABAGAN_DEPLOYER", raising=False)


def platform(db=":memory:", deployer=None, rate=1, settings=ReleaseSettings()):
    clock = ManualClock(T0)
    p = build(db_path=str(db), clock=clock)
    d = deployer or FakeDeployer()
    attach_releases(p, d, FakeTelemetry(d, clock, rate=rate), settings)
    return p, d, clock


def drain(p, name="w"):
    w = p.make_worker(name)
    for _ in range(50):
        if not w.run_once():
            break


def halted(p, d, clock):
    """Release v2 until the gate stops it; returns (incident id, roll_back key)."""
    p.releases.start("v2", *SRE, message="release v2")
    drain(p)
    clock.advance(seconds=21)
    drain(p)
    iid = p.releases.view("REL-1")["incident_id"]
    p.service.confirm_attribution(iid, *SRE)
    p.service.plan(iid)
    step = p.service.get(iid)["plan"]["steps"][0]
    assert step["action"] == "roll_back"
    return iid, step["idempotency_key"]


def test_good_release_rolls_one_instance_at_a_time_with_a_bake_between():
    p, d, clock = platform()
    p.releases.start("v1.1", *SRE, message="release v1.1")
    drain(p)
    assert d.v == {"api-1": "v1.1", "api-2": "v1"}  # the second instance waits for the first one's bake
    clock.advance(seconds=10)
    drain(p)
    assert d.v["api-2"] == "v1"  # bake not over: nothing moves
    clock.advance(seconds=11)
    drain(p)
    assert d.v == {"api-1": "v1.1", "api-2": "v1.1"}
    clock.advance(seconds=21)
    drain(p)
    v = p.releases.view("REL-1")
    assert v["status"] == COMPLETED and v["incident_id"] is None
    assert d.calls == [("api-1", "v1.1"), ("api-2", "v1.1")]
    events = [h["event"] for h in v["history"]]
    assert events == ["release_started", "instance_updated", "bake_passed", "instance_updated", "bake_passed",
                      "release_completed"]
    assert v["history"][2]["data"]["gate"]["errors"] == 0 and v["history"][2]["data"]["conclusive"]


def test_bad_release_halts_at_the_first_instance_and_opens_an_incident_about_itself():
    p, d, clock = platform()
    p.releases.start("v2", *SRE, message="release v2")
    drain(p)
    clock.advance(seconds=21)
    drain(p)
    v = p.releases.view("REL-1")
    assert v["status"] == HALTED and d.v == {"api-1": "v2", "api-2": "v1"}  # api-2 never saw v2
    halt = next(h for h in v["history"] if h["event"] == "release_halted")
    assert halt["data"]["not_updated"] == ["api-2"] and halt["data"]["gate"]["error_ratio"] > 0.05
    assert halt["data"]["gate"]["other_versions"]["errors"] == 0
    inc = p.service.get(v["incident_id"])
    a = inc["attribution"]
    assert a["status"] == "attributed" and a["change_event"] == "REL-1"
    assert (a["object"], a["field"]) == ("Deployment/chabagan-api", IMAGE_FIELD)
    assert a["previous_value"] == "chabagan-api:v1" and a["current_value"] == "chabagan-api:v2"
    assert a["evidence"]["metrics"] and a["evidence"]["logs"] and a["evidence"]["spans"]
    assert any("confined to the 'v2' subset" in r for r in a["reasons"])
    assert p.service.incident_ids() == [v["incident_id"]]  # the release stream is not an incident
    with pytest.raises(InvalidTransition):  # one release at a time
        p.releases.start("v1.1", *SRE)


def test_rollback_runs_through_r5_approval_worker_idempotency_and_verification():
    p, d, clock = platform()
    iid, key = halted(p, d, clock)
    with pytest.raises(RecentHumanChange):  # a human released v2 minutes ago: never rolled back unasked
        p.service.execute(iid, key, "chabagan-agent", "platform")
    assert d.v["api-1"] == "v2"
    p.service.decide_approval(iid, key, *IC)
    assert p.service.queue_execution(iid, key, *IC)["queued"]
    assert d.v["api-1"] == "v2"  # not inline: the worker does it
    drain(p)
    assert d.v == {"api-1": "v1", "api-2": "v1"} and d.calls == [("api-1", "v2"), ("api-1", "v1")]
    # replay: the same key again is answered from the record, the deployment is not touched
    assert p.service.execute(iid, key, *IC)["replayed"] is True
    assert d.calls == [("api-1", "v2"), ("api-1", "v1")]
    executed = [e for e in p.service.history(iid) if e["type"] == "action_executed"]
    assert len(executed) == 1 and executed[0]["data"]["simulated"] is False
    assert executed[0]["data"]["approved_by"] == ["imran.k"]
    rel = p.releases.view("REL-1")
    assert rel["status"] == ROLLED_BACK and rel["rolled_back"] == ["api-1"]
    assert rel["history"][-1]["data"]["idempotency_key"] == key
    with pytest.raises(VerificationPending) as early:  # a rollback that ran is not yet a recovery
        p.service.verify(iid)
    assert "hold not elapsed" in early.value.detail and early.value.http_status == 409
    assert not any(e["type"] == "processing_failed" for e in p.service.history(iid))  # pending is not a failure
    clock.advance(seconds=20)
    v = p.service.verify(iid)
    assert v["recovered"] and v["simulated"] is False and v["sli_after"] == 1.0 and v["sli_before"] < 0.995
    assert v["objective"] == 0.995  # the platform's own SLO, not the payments one
    p.service.close(iid, *IC, note="v2 rolled back")
    assert p.service.get(iid)["status"] == "RESOLVED"
    p.releases.start("v1.1", *SRE)  # the deployment is whole again: the next release may start


def test_rollback_by_a_bot_release_still_needs_the_configured_autonomy_but_not_the_human_hold():
    p, d, clock = platform()
    p.releases.start("v2", "ci@chabagan", "platform", message="release v2")
    drain(p)
    clock.advance(seconds=21)
    drain(p)
    iid = p.releases.view("REL-1")["incident_id"]
    p.service.confirm_attribution(iid, *SRE)
    p.service.plan(iid)
    step = p.service.get(iid)["plan"]["steps"][0]
    guards = {g["guard"]: g["verdict"] for g in step["guards"]}
    assert guards["human-recency"] == "pass" and guards["autonomy-level"] == "needs_approval"
    with pytest.raises(ApprovalRequired):
        p.service.execute(iid, step["idempotency_key"], "chabagan-agent", "platform")


def test_worker_that_dies_mid_release_is_resumed_by_another():
    p, d, clock = platform()
    p.releases.start("v1.1", *SRE)
    first = p.make_worker("worker-1")
    msg = p.store.claim("worker-1", clock.now(), 30)[0]  # worker-1 takes the first step and dies with it
    assert msg.kind == "release.advance" and d.calls == []
    clock.advance(seconds=31)  # its lease runs out
    drain(p, "worker-2")
    assert d.v["api-1"] == "v1.1"
    clock.advance(seconds=21)
    drain(p, "worker-2")
    clock.advance(seconds=21)
    drain(p, "worker-2")
    assert p.releases.view("REL-1")["status"] == COMPLETED and d.calls == [("api-1", "v1.1"), ("api-2", "v1.1")]
    assert first.name == "worker-1"


def test_instance_that_does_not_come_up_fails_the_release_without_touching_the_next():
    d = FakeDeployer(fail_on=("api-1", "v1.1"))
    p, d, clock = platform(deployer=d)
    p.releases.start("v1.1", *SRE)
    drain(p)
    v = p.releases.view("REL-1")
    assert v["status"] == FAILED and d.calls == [("api-1", "v1.1")] and d.v["api-2"] == "v1"


def test_quiet_bake_is_extended_then_passes_on_no_evidence_and_says_so():
    p, d, clock = platform(rate=0)  # no traffic at all
    p.releases.start("v1.1", *SRE)
    drain(p)
    for _ in range(3):
        clock.advance(seconds=21)
        drain(p)
    v = p.releases.view("REL-1")
    events = [h["event"] for h in v["history"]]
    assert events[:5] == ["release_started", "instance_updated", "bake_extended", "bake_extended", "bake_passed"]
    passed = v["history"][4]
    assert passed["data"]["conclusive"] is False and "no evidence of harm" in passed["note"]


def test_failed_rollback_escalates_instead_of_looping():
    p, d, clock = platform()
    iid, key = halted(p, d, clock)
    p.service.decide_approval(iid, key, *IC)
    d.fail_on = ("api-1", "v1")
    p.service.queue_execution(iid, key, *IC)
    drain(p)
    inc = p.service.get(iid)
    assert inc["status"] == "ESCALATED" and d.v["api-1"] == "v2"
    assert any(e["type"] == "processing_failed" for e in p.service.history(iid))


def test_release_and_incident_survive_a_restart(tmp_path):
    db = tmp_path / "p.db"
    p, d, clock = platform(db)
    iid, key = halted(p, d, clock)
    p2 = build(db_path=str(db), clock=clock)  # a new process on the same store and the same deployment
    attach_releases(p2, d, FakeTelemetry(d, clock), ReleaseSettings())
    assert p2.releases.view("REL-1")["status"] == HALTED
    assert p2.service.get(iid)["attribution"]["change_event"] == "REL-1"
    p2.service.decide_approval(iid, key, *IC)
    p2.service.queue_execution(iid, key, *IC)
    drain(p2)
    assert d.v == {"api-1": "v1", "api-2": "v1"}
