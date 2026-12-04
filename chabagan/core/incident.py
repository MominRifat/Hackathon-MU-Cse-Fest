"""Incident command service: the R4-R6 workflow over the event store.

Every command follows the statement's validation order (Section 12):
field presence and type -> identifier resolution -> idempotency ->
authorisation and approval -> state preconditions. A refused command leaves
the incident in its prior state and, where the statement asks for it,
records the refusal.

State is never written: commands append history events (Event Sourcing)
and the store checks every transition atomically.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Mapping, Optional

from chabagan.core.actions import ProposedAction
from chabagan.core.advisory import revert_preview
from chabagan.core.analysis import (Analysis, ScenarioBundle, analyse, attribution_record, blast_record, confirmed,
                                    indicator_record)
from chabagan.core.attribution import ATTRIBUTED, KIND_CONFIG, KIND_UPSTREAM, KIND_WORKLOAD, Attribution
from chabagan.core.errors import (ActionRefused, ApprovalRequired, DuplicateKey, Forbidden, InvalidInput,
                                  InvalidTransition, NotFound, RecentHumanChange, Unavailable, VerificationRequired)
from chabagan.core.indicator import compute_from_requests
from chabagan.core.lifecycle import (ATTRIBUTED as S_ATTRIBUTED, ATTRIBUTING, AWAITING_APPROVAL, DETECTED, ESCALATED,
                                     EXECUTING, NEEDS_REVIEW, PLANNING, RESOLVED, VERIFYING, IncidentState, fold)
from chabagan.core.planner import Plan, PlanStep, build_plan, candidates
from chabagan.core.ports import AuditStore, Clock, LogInterpreter, NewEvent, RemediationFactory, ScenarioSource
from chabagan.core.safety import REFUSE, SafetyContext, SafetyDecision, SafetyPolicy, build_context, evaluate
from chabagan.core.slo import SLOConfig

SEVERITIES = ("SEV-1", "SEV-2", "SEV-3")


@dataclass(frozen=True)
class ServiceSettings:
    agent_actor: str = "chabagan-agent"
    human_roles: tuple[str, ...] = ("sre-oncall", "incident-commander")
    verification_hold_seconds: float = 300.0
    max_remediation_attempts: int = 3
    approval_timeout_minutes: float = 10.0


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _decision_record(step: PlanStep) -> dict[str, Any]:
    d, a = step.decision, step.action
    k = a.kind
    return {
        "order": step.order,
        "action": a.action,
        "ladder_level": k.ladder_level,
        "target": a.target,
        "field": a.field,
        "to_value": a.to_value,
        "idempotency_key": a.idempotency_key,
        "idempotency": k.idempotency,
        "reversible": k.reversible,
        "reversibility": k.reversibility_note,
        "blast_radius": a.effective_blast_radius,
        "via": k.via,
        "targets_change": a.targets_change.change_ref if a.targets_change else None,
        "rationale": list(a.rationale),
        "verdict": d.verdict,
        "guards": [{"guard": r.guard, "verdict": r.verdict, "reason": r.reason, "evidence": list(r.evidence_ids)}
                   for r in d.results],
    }


def _blocking(decision: SafetyDecision) -> list[dict[str, Any]]:
    return [{"guard": r.guard, "verdict": r.verdict, "reason": r.reason, "evidence": list(r.evidence_ids)}
            for r in decision.results if r.verdict != "pass"]


class IncidentService:
    def __init__(self, store: AuditStore, scenarios: ScenarioSource, remediation: RemediationFactory, clock: Clock,
                 slo: SLOConfig, policy: SafetyPolicy, interpreter: LogInterpreter,
                 settings: ServiceSettings = ServiceSettings()):
        self.store = store
        self.scenarios = scenarios
        self.remediation = remediation
        self.clock = clock
        self.slo = slo
        self.policy = policy
        self.interpreter = interpreter
        self.settings = settings
        self._analyses: dict[str, tuple[ScenarioBundle, Analysis]] = {}

    # ------------------------------------------------------------------ plumbing

    def _require_store(self) -> None:
        if not self.store.healthy():
            raise Unavailable("the incident store cannot be reached", detail="the platform fails closed; no action "
                              "is taken while its own audit trail is unavailable")

    def _append(self, st: IncidentState, events: list[NewEvent], idempotency=None):
        self._require_store()
        written = self.store.append(st.incident_id, events, self.clock.now(), st.status, idempotency)
        st_new = fold(st.incident_id, self.store.load(st.incident_id))
        st.__dict__.update(st_new.__dict__)
        return written

    def _state(self, incident_id: str) -> IncidentState:
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise InvalidInput("incident id is required", detail="give an id such as INC-001")
        self._require_store()
        events = self.store.load(incident_id)
        if not events:
            raise NotFound(f"incident {incident_id} was not found", detail="no incident with this id exists; "
                           "the platform does not substitute another")
        return fold(incident_id, events)

    def _scenario(self, scenario_id: str) -> tuple[ScenarioBundle, Analysis]:
        if scenario_id not in self._analyses:
            bundle = self.scenarios.load(scenario_id)
            self._analyses[scenario_id] = (bundle, analyse(bundle, self.slo, self.interpreter))
        return self._analyses[scenario_id]

    def _human(self, actor: Optional[str], role: Optional[str], permission: str) -> None:
        if not actor or not isinstance(actor, str):
            raise InvalidInput("actor is required", detail="name the person making this decision")
        if actor == self.settings.agent_actor or role not in self.settings.human_roles:
            raise Forbidden(f"{actor} ({role or 'no role'}) may not {permission}",
                            detail=f"{permission} needs a named human with one of the roles: "
                                   f"{', '.join(self.settings.human_roles)}")

    def _scenario_now(self, st: IncidentState) -> datetime:
        """Time in the incident's own frame: the scenario decision time plus wall-clock time elapsed since
        the incident was opened. Change ages are judged in this frame."""
        detected = next(e for e in st.events if e.event_type == "incident_detected")
        decision = datetime.fromisoformat(detected.data["decision_time"])
        opened = datetime.fromisoformat(detected.data["opened_at"])
        return decision + (self.clock.now() - opened)

    def _attribution(self, st: IncidentState, bundle: ScenarioBundle, an: Analysis) -> Attribution:
        attr = an.attribution
        for e in st.events:
            if e.event_type in ("attribution_confirmed", "attribution_corrected"):
                d = e.data
                change = self._change(bundle, d["change_event"], attr.change) if d.get("change_event") else None
                attr = confirmed(attr, e.actor, change=change, workload=d.get("workload"), kind=d.get("kind"))
            elif e.event_type == "incident_reopened":
                attr = an.attribution
        return attr

    @staticmethod
    def _change(bundle: ScenarioBundle, ref: str, prefer=None):
        """Resolve a change by its record id (one field) or by commit (may touch several fields)."""
        by_id = [c for c in bundle.evidence.changes if c.id == ref]
        if by_id:
            return by_id[0]
        matches = [c for c in bundle.evidence.changes if ref in (c.change_ref, c.commit_sha)]
        if not matches:
            raise NotFound(f"change {ref} was not found in this incident's change history",
                           detail="name a change from the incident's change events; no other change is substituted")
        if len(matches) == 1:
            return matches[0]
        if prefer is not None and prefer in matches:
            return prefer
        raise InvalidInput(f"commit {ref} changed {len(matches)} fields",
                           detail="name the field's change record: " + ", ".join(
                               f"{c.id} ({c.field})" for c in matches))

    def _safety_ctx(self, st: IncidentState, bundle: ScenarioBundle) -> SafetyContext:
        return build_context(bundle.context, bundle.telemetry.metrics, bundle.evidence,
                             approvals=tuple(sorted(st.approvals)), now=self._scenario_now(st))

    def _applied(self, st: IncidentState) -> list[Mapping[str, Any]]:
        return [e.data for e in st.events if e.event_type == "action_executed"]

    def _plan_actions(self, st: IncidentState, bundle: ScenarioBundle, an: Analysis) -> dict[str, ProposedAction]:
        attr = self._attribution(st, bundle, an)
        acts = {a.idempotency_key: a for a in candidates(attr, an.blast)}
        esc = f"escalate:{st.incident_id}"
        acts[esc] = ProposedAction("escalate", target="on-call", idempotency_key=esc, blast_radius="none",
                                   rationale=["hand over to a human"])
        return acts

    def _plan_revision(self, st: IncidentState) -> int:
        return sum(1 for e in st.events if e.event_type == "plan_proposed") + 1

    # ------------------------------------------------------------------ detect and attribute

    def open_incident(self, scenario_id: str, actor: Optional[str] = None) -> str:
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            raise InvalidInput("scenario is required", detail="give a scenario id such as A")
        self._require_store()
        bundle, an = self._scenario(scenario_id.strip())
        actor = actor or self.settings.agent_actor
        incident_id = self.store.next_incident_id()
        st = IncidentState(incident_id)
        decision_time = bundle.context.decision_time or bundle.telemetry.window.end
        attr = an.attribution
        events = [
            NewEvent("incident_detected", actor, "platform",
                     f"{bundle.title}: user-visible error rate {an.by_requests.user_error_rate or 0:.4%}"
                     + (f", burn-rate page tier {an.ladder.highest_tier}" if an.ladder.pages else ", no page"),
                     {"scenario": bundle.id, "title": bundle.title, "reading": bundle.reading,
                      "decision_time": _iso(decision_time), "opened_at": _iso(self.clock.now()),
                      "pages": an.ladder.pages}, DETECTED),
            NewEvent("indicator_computed", actor, "platform", "indicator, exclusions and burn rate computed",
                     indicator_record(an)),
            NewEvent("status_changed", actor, "platform", "correlating evidence", {}, ATTRIBUTING),
        ]
        if attr.status == ATTRIBUTED:
            events.append(NewEvent("cause_attributed", actor, "platform", attr.summary, attribution_record(attr),
                                   S_ATTRIBUTED))
        else:
            events.append(NewEvent("cause_declined", actor, "platform", attr.summary, attribution_record(attr),
                                   NEEDS_REVIEW))
            preview = revert_preview(attr, self.policy, build_context(
                bundle.context, bundle.telemetry.metrics, bundle.evidence, now=decision_time))
            if preview is not None:
                events.append(NewEvent("safety_preview", actor, "platform", preview.headline(), {
                    "basis": preview.basis, "advice_only": True,
                    "decisions": [_decision_record(PlanStep(i + 1, d)) for i, d in enumerate(preview.decisions)]}))
        events.append(NewEvent("severity_changed", actor, "platform", an.blast.severity_reason,
                               {"severity": an.blast.severity, "reason": an.blast.severity_reason,
                                "blast_radius": blast_record(an.blast)}))
        self._append(st, events)
        return incident_id

    def confirm_attribution(self, incident_id: str, actor: str, role: str, change_event: Optional[str] = None,
                            workload: Optional[str] = None, kind: Optional[str] = None, note: str = "",
                            field: Optional[str] = None, claimed: Optional[Mapping[str, Any]] = None,
                            ruled_out: tuple[str, ...] = ()) -> dict:
        """A reviewer confirms the claimed cause, or supplies one (NEEDS_REVIEW -> ATTRIBUTING -> ATTRIBUTED)."""
        if kind is not None and kind not in (KIND_CONFIG, KIND_WORKLOAD, KIND_UPSTREAM):
            raise InvalidInput(f"kind {kind!r} is not recognised",
                               detail=f"use one of {KIND_CONFIG}, {KIND_WORKLOAD}, {KIND_UPSTREAM}")
        st = self._state(incident_id)
        bundle, an = self._scenario(st.scenario)
        current = self._attribution(st, bundle, an)
        named = None
        if change_event:  # 404 first; a commit that set several fields is narrowed by the field named
            candidates_ = [c for c in bundle.evidence.changes if change_event in (c.change_ref, c.commit_sha)]
            narrowed = [c for c in candidates_ if field and c.field == field]
            named = narrowed[0] if narrowed else self._change(bundle, change_event, current.change)
            for key, value in (claimed or {}).items():  # the caller's claim must match the recorded change
                recorded = {"object": named.object_ref, "previous_value": named.previous_value,
                            "current_value": named.current_value, "field": named.field}.get(key)
                if value is not None and recorded is not None and str(value) != str(recorded):
                    raise InvalidInput(f"{key} {value!r} does not match change {change_event} ({recorded!r})",
                                       detail="correct the field or name the change that set this value")
        self._human(actor, role, "confirm an attribution")
        corrected = bool(named is not None and named is not current.change) \
            or bool(workload and workload != current.workload) or bool(kind and kind != current.kind)
        data = {"change_event": named.id if named else (current.change.id if current.change else None),
                "workload": workload, "kind": kind, "note": note, "ruled_out": list(ruled_out)}
        etype = "attribution_corrected" if corrected else "attribution_confirmed"
        if st.status == S_ATTRIBUTED:
            if st.attribution_confirmed and not corrected:
                return st.attribution
            self._append(st, [NewEvent(etype, actor, role, note or "cause confirmed by reviewer", data)])
            if corrected:
                new = self._attribution(st, bundle, an)
                self._append(st, [NewEvent("cause_attributed", actor, role, new.summary,
                                           {**attribution_record(new), "confirmed_by": actor})])
            return st.attribution
        if st.status != NEEDS_REVIEW:
            raise InvalidTransition(f"{incident_id} is {st.status}; an attribution can be confirmed only while "
                                    f"{S_ATTRIBUTED} or {NEEDS_REVIEW}", state=st.status)
        proposed = confirmed(current, actor, change=named or current.change, workload=workload, kind=kind)
        if proposed.change is None and not proposed.workload and not proposed.target_service:
            raise InvalidInput("nothing to confirm", detail="name the change_event or the workload that caused this")
        self._append(st, [
            NewEvent(etype, actor, role, note or "reviewer supplied the cause", data, ATTRIBUTING),
            NewEvent("cause_attributed", actor, role, proposed.summary,
                     {**attribution_record(proposed), "confirmed_by": actor}, S_ATTRIBUTED),
        ])
        return st.attribution

    def change_severity(self, incident_id: str, actor: str, role: str, severity: str, reason: str) -> None:
        if severity not in SEVERITIES:
            raise InvalidInput(f"severity {severity!r} is not valid", detail=f"use one of {', '.join(SEVERITIES)}")
        if not reason or not reason.strip():
            raise InvalidInput("reason is required", detail="a severity change must state why")
        st = self._state(incident_id)
        self._human(actor, role, "change severity")
        self._append(st, [NewEvent("severity_changed", actor, role, reason,
                                   {"severity": severity, "reason": reason, "previous": st.severity})])

    # ------------------------------------------------------------------ R4 plan

    def plan(self, incident_id: str, actor: Optional[str] = None, role: str = "platform") -> dict:
        actor = actor or self.settings.agent_actor
        st = self._state(incident_id)
        if st.status not in (S_ATTRIBUTED, PLANNING):
            raise InvalidTransition(f"{incident_id} is {st.status}; a plan can be made from {S_ATTRIBUTED} or "
                                    f"{PLANNING}", state=st.status)
        if not st.attribution_confirmed:
            raise ApprovalRequired("the attributed cause has not been confirmed by a reviewer",
                                   detail=f"a generated attribution is not a confirmed cause; one of "
                                          f"{', '.join(self.settings.human_roles)} must confirm it first",
                                   state=st.status)
        return self._plan(st, actor, role)

    def _plan(self, st: IncidentState, actor: str, role: str) -> dict:
        bundle, an = self._scenario(st.scenario)
        attr = self._attribution(st, bundle, an)
        failed = [ProposedAction(d["action"], target=d["target"], field=d.get("field"), to_value=d.get("to_value"),
                                 idempotency_key=k) for k, d in st.executed.items() if k in st.failed_actions]
        # a remediation the platform applied before this incident was opened and that the telemetry shows
        # failing (scenario H) is a failed outcome too: never set that value again
        failed += [ProposedAction("roll_back", target=c.object_ref, field=c.field, to_value=c.current_value,
                                  idempotency_key=f"platform:{c.change_ref}")
                   for c in bundle.evidence.changes if c.source == "platform"]
        plan = build_plan(attr, an.blast, self.policy, self._safety_ctx(st, bundle), st.incident_id,
                          self._plan_revision(st), failed, st.refused_actions)
        record = {"plan_id": plan.plan_id, "revision": self._plan_revision(st), "outcome": plan.outcome,
                  "steps": [_decision_record(s) for s in plan.steps], "skipped": list(plan.skipped),
                  "basis": attr.summary}
        events: list[NewEvent] = []
        if st.status == S_ATTRIBUTED:
            events.append(NewEvent("status_changed", actor, role, "assembling a ladder plan", {}, PLANNING))
        events.append(NewEvent("plan_proposed", actor, role,
                               f"{plan.plan_id}: " + " -> ".join(f"{s.action.action}[{s.decision.verdict}]"
                                                                 for s in plan.steps), record))
        primary = plan.primary
        if st.remediation_attempts >= self.settings.max_remediation_attempts:
            events.append(self._escalation(st, actor, role, an, attr,
                                           f"{st.remediation_attempts} remediation attempts did not recover the "
                                           f"indicator; the platform stops rather than retrying"))
        elif plan.outcome == "escalate":
            reason = "no untried remediation remains" if primary is None else (
                f"{primary.action.action} was refused: " + "; ".join(r.reason for r in primary.decision.refused))
            if primary is not None:
                events.append(NewEvent("action_refused", actor, role, reason, {
                    "idempotency_key": primary.action.idempotency_key, "action": primary.action.action,
                    "target": primary.action.target, "permanent": True, "blocking": _blocking(primary.decision)}))
            events.append(self._escalation(st, actor, role, an, attr, reason, plan))
        elif plan.outcome == "await_approval":
            events.append(NewEvent("approval_requested", actor, role,
                                   f"{primary.action.action} on {primary.action.target} needs approval: "
                                   + "; ".join(r.reason for r in primary.decision.needs_approval),
                                   {"idempotency_key": primary.action.idempotency_key,
                                    "approver_roles": list(self.settings.human_roles),
                                    "blocking": _blocking(primary.decision),
                                    "expires_at": _iso(self.clock.now() + timedelta(
                                        minutes=self.settings.approval_timeout_minutes))}, AWAITING_APPROVAL))
        else:
            events.append(NewEvent("status_changed", actor, role,
                                   f"{primary.action.action} may run within guardrails", {}, EXECUTING))
        self._append(st, events)
        if plan.outcome == "execute" and st.status == EXECUTING:
            self.execute(st.incident_id, primary.action.idempotency_key, actor, role)
        return record

    def _escalation(self, st: IncidentState, actor: str, role: str, an: Analysis, attr: Attribution, reason: str,
                    plan: Optional[Plan] = None) -> NewEvent:
        bundle = {
            "reason": reason,
            "attribution": attribution_record(attr),
            "blast_radius": blast_record(an.blast),
            "executed": [dict(d) for d in st.executed.values()],
            "failed_actions": list(st.failed_actions),
            "last_verification": next((dict(e.data) for e in reversed(st.events)
                                       if e.event_type in ("verification_failed", "recovery_verified")), None),
            "refusals": [dict(e.data) for e in st.events if e.event_type == "action_refused"],
            "safe_alternatives": [_decision_record(s) for s in plan.steps
                                  if s.decision.verdict != REFUSE and s.action.action != "escalate"] if plan else [],
        }
        return NewEvent("incident_escalated", actor, role, reason, bundle, ESCALATED)

    # ------------------------------------------------------------------ approvals

    def _current_plan(self, st: IncidentState) -> Mapping[str, Any]:
        if not st.plan:
            raise NotFound(f"{st.incident_id} has no plan yet", detail="create a plan first")
        return st.plan

    def _step_record(self, st: IncidentState, key: str) -> Mapping[str, Any]:
        for step in self._current_plan(st)["steps"]:
            if step["idempotency_key"] == key:
                return step
        raise NotFound(f"action {key} is not in {st.plan.get('plan_id')}",
                       detail="use an idempotency key from the current plan; no other action is substituted")

    def _decide(self, st: IncidentState, key: str, extra_approval: bool = False) -> SafetyDecision:
        bundle, an = self._scenario(st.scenario)
        action = self._plan_actions(st, bundle, an).get(key)
        if action is None:
            raise NotFound(f"action {key} cannot be rebuilt from the current attribution",
                           detail="the attribution changed since the plan was made; create a new plan")
        ctx = self._safety_ctx(st, bundle)
        if extra_approval:
            ctx = SafetyContext(ctx.now, ctx.human_principals, ctx.controllers, ctx.metrics, ctx.evidence,
                                tuple(sorted(set(ctx.approvals) | {key})))
        return evaluate(action, self.policy, ctx)

    def decide_approval(self, incident_id: str, key: str, actor: str, role: str, decision: str = "approve",
                        note: str = "") -> dict:
        if decision not in ("approve", "reject", "escalate"):
            raise InvalidInput(f"decision {decision!r} is not valid", detail="use approve, reject or escalate")
        if not key:
            raise InvalidInput("idempotency_key is required", detail="name the action being decided")
        st = self._state(incident_id)
        self._step_record(st, key)
        self._human(actor, role, "approve or reject an action")
        if st.status != AWAITING_APPROVAL:
            raise InvalidTransition(f"{incident_id} is {st.status}, not {AWAITING_APPROVAL}",
                                    detail="there is no pending approval to decide", state=st.status)
        bundle, an = self._scenario(st.scenario)
        if decision == "reject":
            self._append(st, [NewEvent("action_rejected", actor, role, note or "rejected by approver",
                                       {"idempotency_key": key}, NEEDS_REVIEW)])
            return {"status": st.status}
        if decision == "escalate":
            self._append(st, [self._escalation(st, actor, role, an, self._attribution(st, bundle, an),
                                               note or f"{actor} escalated instead of approving")])
            return {"status": st.status}
        d = self._decide(st, key, extra_approval=True)
        if d.verdict == REFUSE:
            self._append(st, [NewEvent("action_refused", actor, role,
                                       "approval cannot override a refusal: " + "; ".join(r.reason for r in d.refused),
                                       {"idempotency_key": key, "permanent": True, "blocking": _blocking(d)})])
            raise ActionRefused(f"{key} is refused by the safety chain; approval does not make it safe",
                                detail="; ".join(r.reason for r in d.refused), state=st.status)
        overridden = [{"guard": r.guard, "reason": r.reason} for r in d.results if r.reason.endswith("[approved]")]
        self._append(st, [NewEvent("action_approved", actor, role, note or f"{actor} approved {key}",
                                   {"idempotency_key": key, "approver": actor, "role": role,
                                    "acknowledged": overridden}, EXECUTING)])
        return {"status": st.status, "acknowledged": overridden}

    def expire_approvals(self) -> list[str]:
        """Approval timeout: never auto-approve; escalate (agent.yaml approvals.on_timeout)."""
        expired = []
        now = self.clock.now()
        for incident_id in self.store.incident_ids():
            st = fold(incident_id, self.store.load(incident_id))
            if st.status != AWAITING_APPROVAL:
                continue
            req = next(e for e in reversed(st.events) if e.event_type == "approval_requested")
            if now >= datetime.fromisoformat(req.data["expires_at"]):
                bundle, an = self._scenario(st.scenario)
                self._append(st, [self._escalation(st, self.settings.agent_actor, "platform", an,
                                                   self._attribution(st, bundle, an),
                                                   f"approval for {req.data['idempotency_key']} timed out")])
                expired.append(incident_id)
        return expired

    # ------------------------------------------------------------------ R5 execute

    def execute(self, incident_id: str, key: str, actor: str, role: str = "platform", dry_run: bool = False) -> dict:
        # 1. field presence and type
        if not key or not isinstance(key, str):
            raise InvalidInput("idempotency_key is required", detail="every execution carries an idempotency key")
        if not actor or not isinstance(actor, str):
            raise InvalidInput("actor is required", detail="name who is executing")
        # 2. identifier resolution
        st = self._state(incident_id)
        step = self._step_record(st, key)
        # 3. idempotency (before state: a replay after the incident moved on still gets the original outcome)
        original = self.store.idempotent_outcome(key)
        if original is not None:
            self._append(st, [NewEvent("action_replayed", actor, role,
                                       f"duplicate submission of {key}; side effect not applied again",
                                       {"idempotency_key": key, "original_outcome": dict(original)})])
            return {**original, "replayed": True}
        # 4. authorisation and approval
        d = self._decide(st, key)
        if not d.may_execute_automatically:
            blocking = _blocking(d)
            self._append(st, [NewEvent("action_refused", actor, role,
                                       "; ".join(b["reason"] for b in blocking),
                                       {"idempotency_key": key, "action": step["action"], "target": step["target"],
                                        "permanent": d.verdict == REFUSE, "blocking": blocking})])
            if d.verdict == REFUSE:
                raise ActionRefused(f"{step['action']} on {step['target']} is refused",
                                    detail="; ".join(r.reason for r in d.refused), state=st.status)
            human = [r for r in d.needs_approval if r.guard in ("human-recency", "emergency")]
            if human:
                raise RecentHumanChange(
                    f"{step['target']} was changed by a human too recently for an automatic action",
                    detail="; ".join(r.reason for r in human) + f"; approval is also missing. The incident stays "
                           f"{st.status}; ask one of {', '.join(self.settings.human_roles)} to review",
                    state=st.status)
            raise ApprovalRequired(f"{step['action']} on {step['target']} needs approval",
                                   detail="; ".join(r.reason for r in d.needs_approval)
                                          + f"; approver roles: {', '.join(self.settings.human_roles)}",
                                   state=st.status)
        # 5. state preconditions
        if st.status != EXECUTING:
            raise InvalidTransition(f"{incident_id} is {st.status}, not {EXECUTING}",
                                    detail="an action runs only after its plan step was approved or allowed",
                                    state=st.status)
        bundle, an = self._scenario(st.scenario)
        action = d.action
        world = self.remediation(bundle, self._applied(st))
        if dry_run:
            res = world.apply(action, dry_run=True)
            return {"dry_run": True, "before": res.before, "after": res.after, "note": res.note}
        try:
            res = world.apply(action)
        except Exception as exc:  # the remediation itself failed: escalate, never loop
            self._append(st, [NewEvent("processing_failed", actor, role, f"{action.action} failed: {exc}",
                                       {"idempotency_key": key, "error": str(exc)}),
                              self._escalation(st, actor, role, an, self._attribution(st, bundle, an),
                                               f"{action.action} could not be applied: {exc}")])
            return {"applied": False, "error": str(exc), "status": st.status}
        attr = self._attribution(st, bundle, an)
        outcome = {
            "idempotency_key": key, "action": action.action, "ladder_level": action.kind.ladder_level,
            "target": action.target, "field": action.field, "to_value": action.to_value,
            "also_reverts": [{"field": c.field, "to_value": c.previous_value} for c in action.also_reverts],
            "via": action.kind.via, "before": res.before, "after": res.after, "applied": res.applied,
            "note": res.note, "simulated": res.simulated, "actor": actor,
            "approved_by": [e.actor for e in st.events if e.event_type == "action_approved"
                            and e.data.get("idempotency_key") == key],
            "justified_by": {"attribution": attr.summary, "evidence": {k: list(v) for k, v in attr.evidence.items()},
                             "guards": [{"guard": r.guard, "reason": r.reason} for r in d.results]},
        }
        try:
            self._append(st, [
                NewEvent("action_executed", actor, role,
                         f"{action.action} {action.target} {action.field or ''}: {res.before} -> {res.after}",
                         outcome),
                NewEvent("status_changed", actor, role, "waiting to observe the indicator recover", {}, VERIFYING),
            ], idempotency=(key, outcome))
        except DuplicateKey:  # a concurrent request applied it first: answer as a replay
            return self.execute(incident_id, key, actor, role)
        return outcome

    # ------------------------------------------------------------------ R6 verify, close, escalate

    def verify(self, incident_id: str, actor: Optional[str] = None, role: str = "platform") -> dict:
        actor = actor or self.settings.agent_actor
        st = self._state(incident_id)
        if st.status != VERIFYING:
            raise InvalidTransition(f"{incident_id} is {st.status}, not {VERIFYING}",
                                    detail="verification follows an executed action", state=st.status)
        if st.verification:
            return dict(st.verification)
        bundle, an = self._scenario(st.scenario)
        world = self.remediation(bundle, self._applied(st))
        try:
            tel = world.observe(self.settings.verification_hold_seconds)
        except Exception as exc:
            self._append(st, [NewEvent("processing_failed", actor, role, f"telemetry unavailable: {exc}",
                                       {"stage": "verification", "error": str(exc)})])
            raise Unavailable("the indicator cannot be observed", detail=f"{exc}; the incident stays {st.status}; "
                              "retry verification or review manually", state=st.status) from exc
        res = compute_from_requests(tel.observations, tel.window, self.slo)
        last = next(e.data for e in reversed(st.events) if e.event_type == "action_executed")
        allowed = an.budget.allowed_failures
        charged = an.by_requests.user_errors + res.user_errors
        data = {
            "idempotency_key": last["idempotency_key"],
            "hold_seconds": self.settings.verification_hold_seconds,
            "window": {"start": _iso(tel.window.start), "end": _iso(tel.window.end)},
            "sli_before": an.by_requests.indicator, "sli_after": res.indicator, "objective": self.slo.objective,
            "user_visible_after": [res.user_errors, res.user_total],
            "simulated": any(getattr(o, "id", "").startswith("SIM-") for o in tel.observations[:1]),
            "failures_charged": charged,
            "budget_consumed": None if allowed <= 0 else charged / allowed,
            "budget_assumption": an.budget.assumption,
        }
        recovered = res.indicator is not None and res.indicator >= self.slo.objective
        if recovered:
            self._append(st, [NewEvent("recovery_verified", actor, role,
                                       f"SLI {res.indicator:.4%} >= objective {self.slo.objective:.3%} held for "
                                       f"{self.settings.verification_hold_seconds:g}s", data)])
            return {**data, "recovered": True, "status": st.status}
        reason = (f"SLI {res.indicator if res.indicator is None else f'{res.indicator:.4%}'} stayed below the "
                  f"objective {self.slo.objective:.3%} after {last['action']}")
        self._append(st, [NewEvent("verification_failed", actor, role, reason, {**data, "reason": reason}, PLANNING)])
        self._plan(st, actor, role)  # next rung, or escalation when nothing untried remains
        return {**data, "recovered": False, "reason": reason, "status": st.status}

    def close(self, incident_id: str, actor: str, role: str, note: str = "") -> dict:
        st = self._state(incident_id)
        self._human(actor, role, "close an incident")
        if st.status == RESOLVED:
            raise InvalidTransition(f"{incident_id} is already {RESOLVED}", state=st.status)
        if st.status != VERIFYING or not st.verification:
            self._append(st, [NewEvent("closure_refused", actor, role, "no recorded verification",
                                       {"status": st.status})])
            raise VerificationRequired("a verified recovery must be recorded before closure",
                                       detail="the indicator must be observed back at its objective; a successful "
                                              "action is not a recovery", state=st.status)
        v = st.verification
        closure = {"recovery": {"sli_before": v["sli_before"], "sli_after": v["sli_after"],
                                "objective": v["objective"], "verified_at_seq": next(
                                    e.seq for e in reversed(st.events) if e.event_type == "recovery_verified")},
                   "budget_consumed": v["budget_consumed"], "failures_charged": v["failures_charged"],
                   "budget_assumption": v["budget_assumption"], "note": note, "closed_by": actor}
        self._append(st, [NewEvent("incident_resolved", actor, role,
                                   f"closed; {v['budget_consumed']:.3%} of the error budget consumed", closure,
                                   RESOLVED)])
        return closure

    def resume(self, incident_id: str, actor: str, role: str, note: str = "") -> dict:
        st = self._state(incident_id)
        self._human(actor, role, "resume an escalated incident")
        if st.status != ESCALATED:
            raise InvalidTransition(f"{incident_id} is {st.status}, not {ESCALATED}", state=st.status)
        reason = st.escalations[-1].get("reason") if st.escalations else ""
        self._append(st, [NewEvent("incident_resumed", actor, role, note or f"{actor} took ownership",
                                   {"escalation_reason": reason}, PLANNING)])
        return self._plan(st, actor, role)

    def reopen(self, incident_id: str, actor: str, role: str, reason: str) -> None:
        if not reason or not reason.strip():
            raise InvalidInput("reason is required", detail="state why the incident is reopened")
        st = self._state(incident_id)
        self._human(actor, role, "reopen an incident")
        if st.status != RESOLVED:
            raise InvalidTransition(f"{incident_id} is {st.status}, not {RESOLVED}", state=st.status)
        bundle, an = self._scenario(st.scenario)
        a = an.attribution
        self._append(st, [
            NewEvent("incident_reopened", actor, role, reason, {"reason": reason, "closure": dict(st.closure or {})},
                     ATTRIBUTING),
            NewEvent("cause_attributed" if a.status == ATTRIBUTED else "cause_declined", self.settings.agent_actor,
                     "platform", a.summary, attribution_record(a),
                     S_ATTRIBUTED if a.status == ATTRIBUTED else NEEDS_REVIEW),
        ])

    # ------------------------------------------------------------------ reads (never touch the monitored service)

    def get(self, incident_id: str) -> dict:
        st = self._state(incident_id)
        indicator = next((e.data for e in reversed(st.events) if e.event_type == "indicator_computed"), {})
        blast = next((e.data.get("blast_radius") for e in reversed(st.events)
                      if e.event_type == "severity_changed" and e.data.get("blast_radius")), None)
        return {
            "id": st.incident_id, "status": st.status, "scenario": st.scenario, "severity": st.severity,
            "severity_reason": st.severity_reason, "indicator": indicator, "attribution": st.attribution,
            "attribution_confirmed": st.attribution_confirmed, "blast_radius": blast, "plan": st.plan,
            "approvals": sorted(st.approvals), "executed": list(st.executed.values()),
            "verification": st.verification, "closure": st.closure, "previous_closures": st.previous_closures,
            "budget_consumed": st.budget_consumed, "escalations": st.escalations,
            "history": self.history(incident_id, _state=st),
        }

    def list(self, status: Optional[str] = None, severity: Optional[str] = None) -> list[dict]:
        out = []
        for incident_id in self.store.incident_ids():
            st = fold(incident_id, self.store.load(incident_id))
            if (status and st.status != status) or (severity and st.severity != severity):
                continue
            out.append({"id": incident_id, "status": st.status, "scenario": st.scenario, "severity": st.severity,
                        "summary": st.attribution.get("summary")})
        return out

    def history(self, incident_id: str, _state: Optional[IncidentState] = None) -> list[dict]:
        st = _state or self._state(incident_id)
        return [{"seq": e.seq, "type": e.event_type, "at": _iso(e.timestamp), "actor": e.actor, "role": e.role,
                 "kind": "decision" if e.is_decision else "processing", "from": e.from_status, "to": e.to_status,
                 "note": e.note, "data": dict(e.data)} for e in st.events]
