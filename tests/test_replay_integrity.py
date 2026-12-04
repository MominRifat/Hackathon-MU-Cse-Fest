"""14D concurrency and replay integrity: two identical action submissions with the same idempotency key,
sent at the same moment through two instances that share one store, produce one effect and two records.

Both ways an action can be submitted are covered: the queued path the API uses (admission now, the worker
applies) and the inline execution the worker itself calls.
"""
import threading

import pytest
from conftest import FIXTURES

from chabagan.adapters.clock import ManualClock
from chabagan.bootstrap import build

SRE = ("nadia.rahman", "sre-oncall")
IC = ("imran.k", "incident-commander")
ACTION_RECORDS = ("action_queued", "action_executed", "action_replayed")


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("CHABAGAN_GITOPS_DIR", str(tmp_path / "gitops"))
    monkeypatch.setenv("CHABAGAN_NOTIFY_FILE", str(tmp_path / "notifications.jsonl"))
    monkeypatch.setenv("CHABAGAN_WORKER", "external")


def two_instances(tmp_path):
    """Two platforms on one SQLite file, as api-1 and api-2 are; an approved action ready to submit."""
    start = build(db_path=":memory:", corrected=False, fixtures=FIXTURES).scenarios.load("A").context.decision_time
    a, b = (build(db_path=str(tmp_path / "shared.db"), corrected=False, fixtures=FIXTURES, clock=ManualClock(start))
            for _ in range(2))
    iid = a.service.open_incident("A")
    a.service.confirm_attribution(iid, *SRE)
    a.service.plan(iid)
    key = a.service.get(iid)["plan"]["steps"][0]["idempotency_key"]
    a.service.decide_approval(iid, key, *IC)
    return a, b, iid, key


def together(calls):
    """Run the calls at the same instant; an exception is a result, never swallowed."""
    gate, out = threading.Barrier(len(calls)), [None] * len(calls)

    def run(i, fn):
        gate.wait()
        try:
            out[i] = fn()
        except Exception as exc:  # noqa: BLE001 - the test asserts there is none
            out[i] = exc

    threads = [threading.Thread(target=run, args=(i, fn)) for i, fn in enumerate(calls)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


def records(p, iid):
    return [h for h in p.service.history(iid) if h["type"] in ACTION_RECORDS]


@pytest.mark.parametrize("attempt", range(5))  # a race: one lucky interleaving proves nothing
def test_two_queued_submissions_are_one_effect_and_two_records(tmp_path, attempt):
    a, b, iid, key = two_instances(tmp_path)
    answers = together([lambda p=p: p.service.queue_execution(iid, key, *IC) for p in (a, b)])
    assert not [x for x in answers if isinstance(x, Exception)], answers
    assert sorted(bool(x.get("replayed")) for x in answers) == [False, True]  # one queued, one told it is a duplicate
    assert len(a.store.outbox_messages(iid, 50)) >= 1
    assert [m.kind for m in a.store.outbox_messages(iid, 50)].count("action.execute") == 1

    # two workers race for the one message; exactly one applies it
    workers = [a.make_worker("w1"), b.make_worker("w2")]
    together([lambda w=w: [w.run_once() for _ in range(5)] for w in workers])
    rec = records(a, iid)
    assert [h["type"] for h in rec].count("action_executed") == 1          # one effect
    assert [h["type"] for h in rec].count("action_queued") == 1
    replays = [h for h in rec if h["type"] == "action_replayed"]
    assert len(replays) == 1 and replays[0]["data"]["idempotency_key"] == key  # the second submission is on record
    view = a.service.get(iid)
    assert view["status"] == "VERIFYING" and len(view["executed"]) == 1
    assert view["executed"][0]["after"] == "200"  # applied once: the value, not a double application

    # a later third submission is answered from the stored outcome and recorded again
    third = b.service.queue_execution(iid, key, *IC)
    assert third["replayed"] is True and third["after"] == "200"
    assert [h["type"] for h in records(a, iid)].count("action_replayed") == 2
    assert [h["type"] for h in records(a, iid)].count("action_executed") == 1


@pytest.mark.parametrize("attempt", range(5))
def test_two_inline_executions_are_one_effect_and_two_records(tmp_path, attempt):
    a, b, iid, key = two_instances(tmp_path)
    answers = together([lambda p=p: p.service.execute(iid, key, *IC) for p in (a, b)])
    assert not [x for x in answers if isinstance(x, Exception)], answers
    assert sorted(bool(x.get("replayed")) for x in answers) == [False, True]
    assert {x["after"] for x in answers} == {"200"}  # the duplicate is answered with the original outcome
    kinds = [h["type"] for h in records(a, iid)]
    assert sorted(kinds) == ["action_executed", "action_replayed"]
    assert a.service.get(iid)["status"] == "VERIFYING"


def test_a_clone_starts_from_the_recorded_state_once(tmp_path, monkeypatch):
    """seed/data.zip is unpacked into a missing data/ folder, never into an existing one, and not when switched off."""
    import zipfile

    from chabagan.bootstrap import seed_state

    archive = tmp_path / "data.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("platform.db", b"store")
        z.writestr("custom-scenarios/CUSTOM-001.json", "{}")
    data = tmp_path / "data"
    monkeypatch.setenv("CHABAGAN_SEED", "0")
    assert seed_state(data, archive) is False and not data.exists()
    monkeypatch.delenv("CHABAGAN_SEED")
    assert seed_state(data, archive) is True
    assert (data / "platform.db").read_bytes() == b"store" and (data / "custom-scenarios" / "CUSTOM-001.json").exists()
    (data / "platform.db").write_bytes(b"mine")
    assert seed_state(data, archive) is False and (data / "platform.db").read_bytes() == b"mine"
