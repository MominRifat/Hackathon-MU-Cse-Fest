"""R11: remediation through Git as a Saga (statement Section 18, Figure 10).

safety chain -> revert PR -> human approval -> CI -> merge -> (bridge patch) -> sync confirmed -> verify

Each step is a command with an idempotency key (the saga id) and, where it changes something, a
compensation. On a failure the completed steps are compensated in reverse order. The saga is
event-sourced in the same store as the incidents (stream SAGA-...), and every step runs from the
transactional outbox, so a worker killed between two steps resumes at the next one and a step
retried after a crash does not apply its side effect twice (the adapters are idempotent by key).

What the plan derives from the analysis and the deployment, never from a scenario id:
- Field-level, not commit-level: only the fields the attributed commit changed are set back.
  A later EMERGENCY- commit on the same file (or any other commit's fields) is kept, and CI
  checks that the kept fields are untouched. A plain `git revert` is still previewed, so the
  operator sees whether it would have conflicted with, or undone, that later commit.
- Sync windows: a deny window on the owning application defers the sync to the end of the window.
  The same window pauses self-heal, so an approved out-of-band bridge patch can restore service
  now without a fight; Git already carries the same value when the window ends.
- Interval controllers (Flux-style): an out-of-band write is reverted at the next reconcile. The
  plan predicts when, refuses a bridge patch, and holds verification for at least one interval,
  so a silent regression inside the interval cannot pass as a recovery.
- Verification records cause removed (the live value equals the restored value for the whole
  hold) separately from symptom resolved (the indicator meets the objective for the whole hold).
  A failed verification escalates with a held next step; it does not undo a revert that removed
  the cause, and it never loops.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Mapping, Optional, Protocol

from chabagan.core.errors import Forbidden, InvalidInput, InvalidTransition, NotFound
from chabagan.core.lifecycle import HistoryEvent
from chabagan.core.notify import notifications_for
from chabagan.core.ports import AuditStore, Clock, NewEvent, OutboxMessage
from chabagan.core.telemetry import ChangeRec, MeshContext

PREFIX = "SAGA-"
DEFAULT_ARGO_POLL_MINUTES = 3.0  # Argo CD's default reconciliation timeout (180 s); stated as an assumption


# ---------------------------------------------------------------- driven ports for R11


class GitPullRequests(Protocol):
    """Git pull-request adapter of the Remediation port. Every call is idempotent by the saga key."""

    name: str

    def prepare(self, key: str, repo: str, changes: list[ChangeRec]) -> dict: ...

    def preview_revert(self, key: str, sha: str) -> dict: ...

    def open_pr(self, key: str, plan: Mapping[str, Any]) -> dict: ...

    def close_pr(self, key: str) -> dict: ...

    def ci(self, key: str, plan: Mapping[str, Any]) -> dict: ...

    def merge(self, key: str, approver: str) -> dict: ...

    def revert_merge(self, key: str) -> dict: ...


class GitOpsController(Protocol):
    """The GitOps controller as seen by the platform: when a revision syncs, what the live value is."""

    name: str

    def sync(self, plan: Mapping[str, Any], revision: str, merged_at: datetime) -> dict: ...

    def observe(self, plan: Mapping[str, Any], facts: Mapping[str, Any], start: datetime, minutes: int) -> dict: ...


# ---------------------------------------------------------------- the plan


@dataclass(frozen=True)
class SagaSettings:
    hold_minutes: int = 5
    pr_minutes: float = 1.0  # nominal scenario-time cost of each step (simulated clock; stated)
    ci_minutes: float = 4.0
    merge_minutes: float = 1.0
    approval_timeout_minutes: float = 30.0
    human_roles: tuple[str, ...] = ("sre-oncall", "incident-commander")
    recent_human_minutes: float = 60.0
    healthy_bad_ratio: float = 0.0002  # assumption for the projected indicator once the cause is gone


def _minutes(text: Any) -> Optional[float]:
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smh]?)\s*", str(text or ""))
    if not m:
        return None
    return float(m.group(1)) * {"s": 1 / 60, "m": 1, "h": 60, "": 1}[m.group(2)]


def window_bounds(w: Mapping[str, Any], at: datetime) -> Optional[tuple[datetime, datetime]]:
    """Daily cron 'M H * * *' + duration -> the window that contains `at`, in the fixture's offset."""
    m = re.fullmatch(r"(\d+) (\d+) \* \* \*", str(w.get("schedule", "")).strip())
    dur = _minutes(w.get("duration"))
    if not m or dur is None:
        return None
    for back in (0, 1):
        start = (at - timedelta(days=back)).replace(hour=int(m.group(2)), minute=int(m.group(1)), second=0,
                                                    microsecond=0)
        end = start + timedelta(minutes=dur)
        if start <= at < end:
            return start, end
    return None


def _controller_for(path: str, context: MeshContext) -> Optional[dict]:
    root = path.split("/")[0] if path else ""
    for c in context.controllers:
        cp = str(c.get("path", ""))
        if cp and (path.startswith(cp) or cp.endswith(root) or root and root in cp):
            return dict(c)
    return dict(context.controllers[0]) if context.controllers else None


def build_plan(analysis: Mapping[str, Any], changes: list[ChangeRec], context: MeshContext, decision_time: datetime,
               settings: SagaSettings = SagaSettings()) -> dict:
    """The saga plan for an attributed Git change, or a refusal naming why Git is not the path."""
    att = analysis.get("attribute") or {}
    if att.get("status") != "attributed":
        return {"refused": f"attribution status is {att.get('status')}: there is no attributed change to revert"}
    ver = analysis.get("verify") or {}
    if ver.get("cause_removed"):
        return {"refused": f"the cause is already removed ({(ver.get('removals') or [{}])[-1].get('id')}); "
                           f"{ver.get('verdict') or 'see verification'}: another revert would not help"}
    cands = [c for c in att.get("candidates", []) if c.get("source") == "git" and not c.get("ruled_out_by")]
    primary = att.get("primary") or {}
    by_id = {c.id: c for c in changes}
    emergency_primary = primary.get("emergency") and primary.get("source") == "git"
    target_entry = next((c for c in cands if not c.get("emergency") and c.get("score", 0) >= 2), None)
    if primary.get("source") != "git" and not target_entry:
        return {"refused": f"the attributed change {primary.get('id')} came from {primary.get('source')}, not Git: "
                           f"it is restored through its own source, not a revert PR"}
    if not target_entry:
        return {"refused": f"{primary.get('id')} is an emergency change "
                           f"({(primary.get('emergency') or {}).get('change_record') or 'no change record'}); the "
                           "platform does not revert it and no other Git change fits the mechanism"}
    target = by_id[target_entry["id"]]
    path = str(target.extra.get("path", ""))
    repo = str(target.extra.get("repo", ""))
    later = [c for c in changes if c.source == "git" and c.at > target.at and c.extra.get("path") == path]
    keeps = [{"id": c.id, "fields": [f[0] for f in c.fields], "emergency": c.emergency,
              "change_record": c.change_record, "message": c.message} for c in later]
    edits = [{"field": f, "from": cur, "to": prev} for f, prev, cur in target.fields]
    ctrl = _controller_for(path, context) or {}
    kind = "flux" if str(ctrl.get("kind", "")).lower() == "kustomization" or ctrl.get("name") == "flux" else (
        "argocd" if ctrl else "none")
    interval = _minutes(ctrl.get("interval")) if kind == "flux" else (DEFAULT_ARGO_POLL_MINUTES if kind == "argocd"
                                                                      else None)
    windows = []
    for w in context.sync_windows:
        app = ctrl.get("app") or ctrl.get("name")
        if w.get("kind") == "deny" and (not w.get("applications") or app in w.get("applications", [])):
            b = window_bounds(w, decision_time)
            if b:
                windows.append({"start": b[0].isoformat(), "end": b[1].isoformat(), "schedule": w.get("schedule"),
                                "duration": w.get("duration"), "manual_sync": bool(w.get("manual_sync"))})
    reconciles = sorted((c.at for c in changes if c.source == "gitops" and
                         str(c.extra.get("controller", c.author)).lower() == kind and c.revision), reverse=True)
    regressions = [c for c in changes if c.source == "gitops" and "drift" in str(c.extra.get("result", "")).lower()]
    oob = [c for c in changes if c.source == "k8s_audit" and c.verb in ("patch", "update")
           and c.object.split("/")[-1] == target.object.split("/")[-1] and c.at > target.at]
    predictions = []
    if kind == "flux" and interval:
        last = reconciles[0] if reconciles else None
        predictions.append(
            f"{ctrl.get('name', 'flux')} reconciles {path or 'the path'} every {interval:g} min"
            + (f" (last at {last.strftime('%H:%M')})" if last else "")
            + ": an out-of-band write is reverted at the next reconcile, silently, while the indicator still looks "
              "healthy. No bridge patch; verification holds for at least one interval.")
        for c in oob:
            undone = next((r for r in regressions if r.at > c.at), None)
            if undone:
                predictions.append(f"observed: the out-of-band fix at {c.at.strftime('%H:%M')} ({c.author}) was "
                                   f"undone by {undone.id} at {undone.at.strftime('%H:%M')} "
                                   f"({(undone.at - c.at).total_seconds() / 60:g} min later): exactly that regression")
    if windows:
        w = windows[0]
        predictions.append(f"deny sync window {w['schedule']} for {w['duration']} is active until "
                           f"{w['end'][11:16]}: the merged revision syncs then"
                           + ("" if w["manual_sync"] else " (manual sync is disabled too)")
                           + ". Self-heal is paused by the same window, so an approved bridge patch is not fought.")
    if kind == "argocd" and ctrl.get("self_heal") and not windows:
        predictions.append(f"{ctrl.get('name')} self-heal owns {ctrl.get('path')}: an out-of-band write would be "
                           "reverted, so the fix goes through Git only")
    bridge = bool(windows) and kind != "flux"
    hold = settings.hold_minutes + (int(interval) if kind == "flux" and interval else 0)
    steps = ["safety_chain", "open_pr", "approval", "ci", "merge"] + (["bridge_patch"] if bridge else []) + [
        "sync", "verify"]
    sli = next((s for s in (analysis.get("observe") or {}).get("slis", []) if s.get("kind") == "availability"), {})
    burn = (sli.get("last_hour") or {}).get("burn") or 0
    objective = sli.get("objective") or 0.999
    plain = "a whole-commit revert" + (
        f" would sit next to later commits on {path} ({', '.join(k['id'] for k in keeps)}); "
        "the PR changes only the attributed fields and keeps theirs" if keeps else
        " and the field-level edit are the same here: the commit changed only these fields")
    return {
        "target": {"id": target.id, "object": target.object, "path": path, "repo": repo, "author": target.author,
                   "merged_by": target.merged_by, "at": target.at.isoformat(), "message": target.message},
        "mode": "field-level", "edits": edits, "keeps": keeps, "plain_revert": plain,
        "controller": {"kind": kind, "name": ctrl.get("name") or ctrl.get("app"), "app": ctrl.get("app"),
                       "path": ctrl.get("path"), "self_heal": bool(ctrl.get("self_heal")),
                       "interval_minutes": interval,
                       "last_reconcile": reconciles[0].isoformat() if reconciles else None,
                       "assumed_poll": kind == "argocd"},
        "sync_windows": windows, "bridge_patch": bridge, "predictions": predictions, "hold_minutes": hold,
        "steps": steps, "decision_time": decision_time.isoformat(),
        "indicator": {"sli": sli.get("id"), "objective": objective,
                      "incident_bad_ratio": round(burn * (1 - objective), 6),
                      "healthy_bad_ratio": settings.healthy_bad_ratio},
        "emergency_primary": {"id": primary["id"], "change_record": (primary.get("emergency") or {}).get(
            "change_record")} if emergency_primary else None,
        "attribution": att.get("summary", "")[:300],
    }


# ---------------------------------------------------------------- the event-sourced saga


@dataclass
class SagaState:
    saga_id: str
    scenario: str = ""
    plan: dict = field(default_factory=dict)
    status: str = "new"  # running | waiting | completed | failed | compensating | compensated | refused | escalated
    index: int = 0
    done: dict = field(default_factory=dict)  # step -> result
    compensated: list = field(default_factory=list)
    approval: Optional[dict] = None
    rejected: Optional[dict] = None
    abort: Optional[dict] = None
    failure: Optional[dict] = None
    sim_now: Optional[datetime] = None
    events: list = field(default_factory=list)

    @property
    def steps(self) -> list[str]:
        return list(self.plan.get("steps", []))

    @property
    def current(self) -> Optional[str]:
        return self.steps[self.index] if self.index < len(self.steps) else None


def fold_saga(saga_id: str, events: list[HistoryEvent]) -> SagaState:
    s = SagaState(saga_id)
    for e in events:
        d = e.data
        t = e.event_type
        if t == "saga_started":
            s.scenario, s.plan, s.status = d["scenario"], dict(d["plan"]), "running"
            s.sim_now = datetime.fromisoformat(d["plan"]["decision_time"])
        elif t == "saga_step_done":
            s.done[d["step"]] = d["result"]
            s.index = s.steps.index(d["step"]) + 1
            s.status = "running"
            if d.get("sim_at"):
                s.sim_now = datetime.fromisoformat(d["sim_at"])
        elif t == "saga_waiting":
            s.status = "waiting"
        elif t == "saga_approved":
            s.approval = {"actor": e.actor, "role": e.role, "note": e.note, "at": e.timestamp.isoformat()}
            s.status = "running"
        elif t == "saga_rejected":
            s.rejected = {"actor": e.actor, "role": e.role, "note": e.note}
        elif t == "saga_step_failed":
            s.failure = {"step": d["step"], "reason": e.note, "result": d.get("result")}
            s.status = "compensating" if d.get("compensate") else "failed"
        elif t == "saga_abort_requested":
            s.abort = {"actor": e.actor, "role": e.role, "reason": e.note}
            s.status = "compensating"
        elif t == "saga_compensation_done":
            s.compensated.append(d["step"])
        elif t in ("saga_completed", "saga_compensated", "saga_refused", "saga_escalated"):
            s.status = {"saga_completed": "completed", "saga_compensated": "compensated",
                        "saga_refused": "refused", "saga_escalated": "escalated"}[t]
        s.events.append(e)
    return s


COMPENSABLE = {"open_pr": "close the pull request and delete its branch",
               "merge": "revert the merge with a new commit (no history rewrite) and let the controller sync it",
               "bridge_patch": "set the live value back to what it was before the bridge patch"}


def saga_key(scenario: str, target: str) -> str:
    return PREFIX + hashlib.sha1(f"{scenario}:{target}".encode()).hexdigest()[:8].upper()


class SagaService:
    """IncidentCommand side of R11: start, approve/reject, abort, and advance (run by the worker)."""

    def __init__(self, store: AuditStore, clock: Clock, analyse, git: GitPullRequests, controller: GitOpsController,
                 settings: SagaSettings = SagaSettings(), actor: str = "chabagan-agent"):
        self.store = store
        self.clock = clock
        self.analyse = analyse  # scenario id -> (analysis dict, list[ChangeRec], MeshContext, decision_time)
        self.git = git
        self.controller = controller
        self.settings = settings
        self.actor = actor

    # ------------------------------------------------------------ reads

    def state(self, saga_id: str) -> SagaState:
        if not isinstance(saga_id, str) or not saga_id.startswith(PREFIX):
            raise InvalidInput("saga id is required", detail="give an id such as SAGA-1A2B3C4D")
        events = self.store.load(saga_id)
        if not events:
            raise NotFound(f"saga {saga_id} was not found", detail="start one from an attributed Part II analysis")
        return fold_saga(saga_id, events)

    def ids(self) -> list[str]:
        return [i for i in self.store.incident_ids() if i.startswith(PREFIX)]

    def view(self, saga_id: str) -> dict:
        s = self.state(saga_id)
        steps = []
        for i, name in enumerate(s.steps):
            st = "done" if name in s.done else ("compensated" if name in s.compensated else (
                s.status if i == s.index and s.status in ("waiting", "failed", "compensating") else "pending"))
            if name in s.compensated:
                st = "compensated"
            if s.failure and s.failure["step"] == name:
                st = "failed"
            steps.append({"step": name, "status": st, "result": s.done.get(name),
                          "compensation": COMPENSABLE.get(name, "nothing to undo")})
        return {"saga_id": s.saga_id, "scenario": s.scenario, "status": s.status, "current": s.current,
                "plan": s.plan, "steps": steps, "approval": s.approval, "rejected": s.rejected, "abort": s.abort,
                "failure": s.failure, "compensated": s.compensated,
                "scenario_time": s.sim_now.isoformat() if s.sim_now else None,
                "history": [{"seq": e.seq, "type": e.event_type, "at": e.timestamp.isoformat(), "actor": e.actor,
                             "role": e.role, "note": e.note} for e in s.events]}

    # ------------------------------------------------------------ commands

    def _append(self, s: SagaState, events: list[NewEvent], advance: bool = True) -> None:
        msgs = list(notifications_for(s.saga_id, events))
        if advance:
            msgs.append(OutboxMessage("saga.advance", {"saga_id": s.saga_id},
                                      f"saga:{s.saga_id}:{len(s.events) + len(events)}"))
        self.store.append(s.saga_id, events, self.clock.now(), None, None, msgs)
        s.__dict__.update(fold_saga(s.saga_id, self.store.load(s.saga_id)).__dict__)

    def start(self, scenario: str, actor: str, role: str) -> dict:
        if not actor:
            raise InvalidInput("actor is required", detail="name who starts the remediation")
        analysis, changes, context, decision_time = self.analyse(scenario)
        plan = build_plan(analysis, changes, context, decision_time, self.settings)
        if plan.get("refused"):
            raise Forbidden(f"no Git remediation for {scenario}", detail=plan["refused"])
        sid = saga_key(scenario, plan["target"]["id"])
        if self.store.load(sid):  # idempotent start: the same scenario and target is one saga
            return self.view(sid) | {"existing": True}
        s = SagaState(sid)
        prep = self.git.prepare(sid, plan["target"]["repo"], [c for c in changes if c.source == "git"])
        plan["repository"] = prep
        self._append(s, [NewEvent("saga_started", actor, role,
                                  f"Git remediation of {plan['target']['id']} ({plan['mode']}): "
                                  + "; ".join(f"{e['field']} {e['from']} -> {e['to']}" for e in plan["edits"]),
                                  {"scenario": scenario, "plan": plan})] + ([NewEvent(
            "owner_paged", actor, role, f"owner of emergency change {plan['emergency_primary']['id']} "
            f"({plan['emergency_primary'].get('change_record') or 'no change record'}) paged: the platform keeps that "
            f"change and reverts only {plan['target']['id']}'s fields", plan["emergency_primary"])]
            if plan.get("emergency_primary") else []))
        return self.view(sid)

    def decide(self, saga_id: str, actor: str, role: str, approve: bool, note: str = "") -> dict:
        if not actor:
            raise InvalidInput("actor is required", detail="name the approver")
        if role not in self.settings.human_roles:
            raise Forbidden(f"role {role!r} cannot approve a Git remediation",
                            detail=f"approver roles: {', '.join(self.settings.human_roles)}")
        s = self.state(saga_id)
        if s.current != "approval" or s.status not in ("waiting", "running"):
            raise InvalidTransition(f"{saga_id} is not waiting for approval", detail=f"status {s.status}, "
                                    f"step {s.current}", state=s.status)
        self._append(s, [NewEvent("saga_approved" if approve else "saga_rejected", actor, role,
                                  note or ("approved the exact PR and steps" if approve else "rejected"),
                                  {"pr": (s.done.get("open_pr") or {}).get("pr")})])
        return self.view(saga_id)

    def abort(self, saga_id: str, actor: str, role: str, reason: str) -> dict:
        if role not in self.settings.human_roles:
            raise Forbidden(f"role {role!r} cannot abort a remediation", detail="a named human aborts")
        s = self.state(saga_id)
        if s.status in ("completed", "compensated", "refused"):
            raise InvalidTransition(f"{saga_id} is {s.status}", detail="nothing left to abort", state=s.status)
        self._append(s, [NewEvent("saga_abort_requested", actor, role, reason, {})])
        return self.view(saga_id)

    def expire(self) -> list[str]:
        """An approval that waits too long escalates; it never auto-approves."""
        out = []
        for sid in self.ids():
            s = self.state(sid)
            if s.status == "waiting" and s.current == "approval":
                since = next(e.timestamp for e in reversed(s.events) if e.event_type == "saga_waiting")
                if (self.clock.now() - since).total_seconds() > self.settings.approval_timeout_minutes * 60:
                    self._append(s, [NewEvent("saga_escalated", self.actor, "platform",
                                              f"approval not given within {self.settings.approval_timeout_minutes:g} "
                                              "min: escalated; the PR stays open, nothing was merged", {})],
                                 advance=False)
                    out.append(sid)
        return out

    # ------------------------------------------------------------ the worker's handler

    def advance(self, saga_id: str) -> dict:
        """Run exactly one step (or one compensation) and queue the next. Safe to call twice."""
        s = self.state(saga_id)
        if s.status in ("completed", "compensated", "refused", "escalated", "failed"):
            return {"saga_id": saga_id, "status": s.status, "noop": True}
        if s.status == "compensating" or s.rejected and s.current == "approval":
            return self._compensate_next(s)
        step = s.current
        if step is None:
            self._append(s, [NewEvent("saga_completed", self.actor, "platform", "every step done", {})], advance=False)
            return {"saga_id": saga_id, "status": "completed"}
        result, sim_at, fail = getattr(self, f"_step_{step}")(s)
        if result is None:  # waiting for a human
            if s.status != "waiting":
                self._append(s, [NewEvent("saga_waiting", self.actor, "platform", fail or "waiting", {"step": step})],
                             advance=False)
            return {"saga_id": saga_id, "status": "waiting", "step": step}
        if fail:
            terminal = step in ("safety_chain", "verify")
            ev = NewEvent("saga_step_failed", self.actor, "platform", fail,
                          {"step": step, "result": result, "compensate": not terminal})
            tail = []
            if step == "safety_chain":
                tail = [NewEvent("saga_refused", self.actor, "platform", fail, {})]
            elif step == "verify":
                tail = [NewEvent("saga_escalated", self.actor, "platform",
                                 "verification failed: escalated with the held next step; the revert is kept because "
                                 "undoing it would re-apply the attributed cause", {"held": result.get("next_step")})]
            self._append(s, [ev] + tail, advance=not terminal)
            return {"saga_id": saga_id, "status": s.status, "step": step, "failed": fail}
        self._append(s, [NewEvent("saga_step_done", self.actor, "platform", result.get("summary", step),
                                  {"step": step, "result": result, "sim_at": sim_at.isoformat() if sim_at else None})])
        return {"saga_id": saga_id, "status": s.status, "step": step, "done": True}

    def _compensate_next(self, s: SagaState) -> dict:
        todo = [n for n in reversed(s.steps) if n in s.done and n in COMPENSABLE and n not in s.compensated]
        if not todo:
            why = (s.abort or {}).get("reason") or (s.rejected or {}).get("note") or (s.failure or {}).get("reason")
            self._append(s, [NewEvent("saga_compensated", self.actor, "platform",
                                      "compensations ran in reverse order "
                                      f"({', '.join(s.compensated) or 'none needed'})"
                                      f"; cause: {why}", {"compensated": s.compensated})], advance=False)
            return {"saga_id": s.saga_id, "status": "compensated"}
        name = todo[0]
        if name == "open_pr":
            res = self.git.close_pr(s.saga_id)
        elif name == "merge":
            res = self.git.revert_merge(s.saga_id)
            res["sync"] = self.controller.sync(s.plan, res.get("revision", ""), s.sim_now or self.clock.now())
        else:
            res = {"restored": [{"field": e["field"], "to": e["from"]} for e in s.plan["edits"]], "simulated": True}
        self._append(s, [NewEvent("saga_compensation_done", self.actor, "platform", f"compensated {name}: "
                                  f"{COMPENSABLE[name]}", {"step": name, "result": res})])
        return {"saga_id": s.saga_id, "status": "compensating", "compensated": name}

    # ------------------------------------------------------------ steps: (result, scenario time, failure)

    def _step_safety_chain(self, s: SagaState):
        p, t = s.plan, s.sim_now
        guards = []
        target_at = datetime.fromisoformat(p["target"]["at"])
        age = (t - target_at).total_seconds() / 60
        guards.append({"guard": "human-recency", "verdict": "approval" if age < self.settings.recent_human_minutes
                       else "pass", "reason": f"{p['target']['id']} by {p['target']['author']} landed {age:g} min ago"})
        if p.get("emergency_primary"):
            ep = p["emergency_primary"]
            guards.append({"guard": "emergency", "verdict": "pass",
                           "reason": f"emergency {ep['id']} ({ep.get('change_record') or 'no change record'}) is "
                                     "not reverted; the PR keeps its fields and its owner is paged"})
        else:
            guards.append({"guard": "emergency", "verdict": "pass", "reason": "the target is not an emergency change"})
        c = p["controller"]
        guards.append({"guard": "self-heal ownership", "verdict": "pass",
                       "reason": f"{c['name'] or 'no controller'} owns {c['path'] or 'the path'}: the fix goes through "
                                 "Git, the controller's source of truth" if c["kind"] != "none" else
                       "no controller owns the path"})
        guards.append({"guard": "sync window", "verdict": "pass",
                       "reason": p["predictions"][0] if p["sync_windows"] else "no deny window is active"})
        guards.append({"guard": "idempotency", "verdict": "pass", "reason": f"saga key {s.saga_id}: one PR, one merge"})
        guards.append({"guard": "blast radius", "verdict": "pass",
                       "reason": f"{len(p['edits'])} field(s) on {p['target']['object']}"})
        guards.append({"guard": "autonomy level", "verdict": "approval",
                       "reason": "L1 for every R11 Git remediation: a human approves the exact PR"})
        guards.append({"guard": "approval", "verdict": "approval", "reason": "required before CI results merge"})
        bad = [e for e in p["edits"] if str(e["to"]).strip() in ("", "0", "None")]
        if bad:
            return {"guards": guards}, t, f"refused by the policy guard: restoring {bad[0]['field']} to " \
                                         f"{bad[0]['to']!r} would admit nothing"
        return {"guards": guards, "summary": "safety chain: Git path allowed, approval required"}, t, None

    def _step_open_pr(self, s: SagaState):
        pr = self.git.open_pr(s.saga_id, s.plan)
        preview = self.git.preview_revert(s.saga_id, s.plan["target"]["id"])
        return ({"pr": pr, "plain_revert_preview": preview,
                 "summary": f"opened {pr['id']} on {pr['branch']}: field-level edit; plain `git revert` "
                            + ("conflicts" if preview.get("conflict") else "applies cleanly")},
                s.sim_now + timedelta(minutes=self.settings.pr_minutes), None)

    def _step_approval(self, s: SagaState):
        if s.approval:
            return {"approved_by": s.approval, "summary": f"approved by {s.approval['actor']} "
                                                          f"({s.approval['role']})"}, s.sim_now, None
        return None, None, (f"waiting for one of {', '.join(self.settings.human_roles)} to approve "
                            f"{(s.done.get('open_pr') or {}).get('pr', {}).get('id', 'the PR')}")

    def _step_ci(self, s: SagaState):
        ci = self.git.ci(s.saga_id, s.plan)
        t = s.sim_now + timedelta(minutes=self.settings.ci_minutes)
        if not ci["passed"]:
            failed = [c for c in ci["checks"] if not c["ok"]]
            return ci, t, f"CI failed: {failed[0]['name']}: {failed[0]['detail']}"
        return ci | {"summary": f"CI passed ({len(ci['checks'])} checks)"}, t, None

    def _step_merge(self, s: SagaState):
        m = self.git.merge(s.saga_id, s.approval["actor"] if s.approval else "unknown")
        at = s.sim_now + timedelta(minutes=self.settings.merge_minutes)
        return m | {"at": at.isoformat(), "summary": f"merged as {m['revision']}"}, at, None

    def _step_bridge_patch(self, s: SagaState):
        return ({"patched": [{"field": e["field"], "from": e["from"], "to": e["to"]} for e in s.plan["edits"]],
                 "at": s.sim_now.isoformat(), "simulated": True,
                 "summary": "bridge patch applied out-of-band while self-heal is paused by the deny window; Git "
                            "already carries the same value"}, s.sim_now, None)

    def _step_sync(self, s: SagaState):
        merge = s.done["merge"]
        sync = self.controller.sync(s.plan, merge["revision"], s.sim_now)
        if sync["status"] != "synced":
            return sync, s.sim_now, f"sync not confirmed: {sync.get('reason', sync['status'])}"
        at = datetime.fromisoformat(sync["at"])
        return sync | {"summary": f"controller synced {merge['revision']} at {at.strftime('%H:%M')}"
                       + (f" ({sync['reason']})" if sync.get("reason") else "")}, max(at, s.sim_now), None

    def _step_verify(self, s: SagaState):
        facts = {"merged_at": s.done["merge"].get("at"), "synced_at": s.done["sync"]["at"],
                 "bridge_at": (s.done.get("bridge_patch") or {}).get("at")}
        start = datetime.fromisoformat(facts["bridge_at"] or facts["synced_at"])
        hold = int(s.plan["hold_minutes"])
        obs = self.controller.observe(s.plan, facts, start, hold)
        objective = s.plan["indicator"]["objective"]
        minutes = obs["minutes"]
        cause_removed = all(m["restored"] for m in minutes)
        symptom = all(m["bad_ratio"] <= 1 - objective for m in minutes)
        res = {"hold_minutes": hold, "window": {"start": start.isoformat(),
                                                "end": (start + timedelta(minutes=hold)).isoformat()},
               "cause_removed": cause_removed, "symptom_resolved": symptom, "simulated": obs.get("simulated", True),
               "method": obs.get("method"), "regressions": obs.get("regressions", []),
               "minutes_bad": sum(1 for m in minutes if m["bad_ratio"] > 1 - objective),
               "counterfactual_out_of_band": obs.get("counterfactual_out_of_band")}
        end = start + timedelta(minutes=hold)
        if cause_removed and symptom:
            return res | {"verdict": "cause removed and symptom resolved",
                          "summary": f"verified over a {hold}-min hold"}, end, None
        if cause_removed:
            res["next_step"] = {"action": "shed_load", "ladder_level": 2, "held": True,
                                "reason": "cause removed, symptom persists: retries sustain the overload"}
            return res | {"verdict": "cause removed, symptom persists"}, end, "cause removed, symptom persists"
        return res | {"verdict": "cause re-applied (silent regression)"}, end, \
            "cause re-applied inside the hold: " + "; ".join(r["note"] for r in obs.get("regressions", [])[:1])
