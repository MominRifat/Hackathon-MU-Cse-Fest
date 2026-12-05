"""Incident lifecycle (statement Section 9) as a State machine over an event stream.

State is never written directly: it is rebuilt by folding history events
(Event Sourcing). An event that would make an invalid transition cannot be
appended, so invalid transitions are impossible by construction.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Optional

from chabagan.core.errors import InvalidTransition

DETECTED = "DETECTED"
ATTRIBUTING = "ATTRIBUTING"
ATTRIBUTED = "ATTRIBUTED"
NEEDS_REVIEW = "NEEDS_REVIEW"
PLANNING = "PLANNING"
AWAITING_APPROVAL = "AWAITING_APPROVAL"
EXECUTING = "EXECUTING"
VERIFYING = "VERIFYING"
RESOLVED = "RESOLVED"
ESCALATED = "ESCALATED"

STATUSES = (DETECTED, ATTRIBUTING, ATTRIBUTED, NEEDS_REVIEW, PLANNING, AWAITING_APPROVAL,
            EXECUTING, VERIFYING, RESOLVED, ESCALATED)

TRANSITIONS: dict[str, frozenset[str]] = {
    DETECTED: frozenset({ATTRIBUTING}),
    ATTRIBUTING: frozenset({ATTRIBUTED, NEEDS_REVIEW}),
    NEEDS_REVIEW: frozenset({ATTRIBUTING}),
    ATTRIBUTED: frozenset({PLANNING, NEEDS_REVIEW}),
    PLANNING: frozenset({AWAITING_APPROVAL, EXECUTING, ESCALATED, NEEDS_REVIEW}),
    AWAITING_APPROVAL: frozenset({EXECUTING, NEEDS_REVIEW, ESCALATED}),  # timeout escalates
    EXECUTING: frozenset({VERIFYING, ESCALATED, NEEDS_REVIEW}),
    VERIFYING: frozenset({RESOLVED, PLANNING, ESCALATED}),
    RESOLVED: frozenset({ATTRIBUTING}),  # reopen, preserving the closure
    ESCALATED: frozenset({PLANNING}),  # a human resumes
}

# Processing events (what the pipeline did) vs decision events (what a human decided).
PROCESSING_EVENTS = frozenset({
    "incident_detected", "indicator_computed", "cause_attributed", "cause_declined", "severity_changed",
    "plan_proposed", "approval_requested", "action_executed", "action_replayed", "action_refused",
    "recovery_verified", "verification_failed", "incident_escalated", "safety_preview",
    "closure_refused", "status_changed", "processing_failed", "agent_step", "input_flagged",
    "agent_stopped", "evidence_read",
})
DECISION_EVENTS = frozenset({
    "attribution_confirmed", "attribution_corrected", "action_approved", "action_rejected",
    "incident_resolved", "incident_resumed", "incident_reopened", "autonomy_changed",
    "kill_switch_changed", "plan_edited", "agent_taken_over",
})


@dataclass(frozen=True)
class HistoryEvent:
    """Minimum history fields: type, timestamp, actor/role, record id, note or before/after."""

    seq: int
    incident_id: str
    event_type: str
    timestamp: datetime
    actor: str
    role: str
    note: str
    data: Mapping[str, Any] = field(default_factory=dict)
    from_status: Optional[str] = None
    to_status: Optional[str] = None

    @property
    def is_decision(self) -> bool:
        return self.event_type in DECISION_EVENTS


@dataclass
class IncidentState:
    incident_id: str
    status: Optional[str] = None
    scenario: Optional[str] = None
    severity: Optional[str] = None
    severity_reason: str = ""
    attribution: Mapping[str, Any] = field(default_factory=dict)
    attribution_confirmed: bool = False
    plan: Mapping[str, Any] = field(default_factory=dict)
    approvals: set[str] = field(default_factory=set)
    executed: dict[str, Mapping[str, Any]] = field(default_factory=dict)  # idempotency key -> outcome
    failed_actions: list[str] = field(default_factory=list)
    verification: Optional[Mapping[str, Any]] = None
    closure: Optional[Mapping[str, Any]] = None
    previous_closures: list[Mapping[str, Any]] = field(default_factory=list)
    budget_consumed: Optional[float] = None
    remediation_attempts: int = 0
    reopen_count: int = 0
    refused_actions: list[str] = field(default_factory=list)
    escalations: list[Mapping[str, Any]] = field(default_factory=list)
    events: list[HistoryEvent] = field(default_factory=list)

    @property
    def decisions(self) -> list[HistoryEvent]:
        return [e for e in self.events if e.is_decision]


def check_transition(current: Optional[str], target: str) -> None:
    if target not in STATUSES:
        raise InvalidTransition(f"unknown status {target!r}", state=current)
    if current is None:
        if target != DETECTED:
            raise InvalidTransition(f"a new incident starts at {DETECTED}, not {target}")
        return
    if target not in TRANSITIONS[current]:
        allowed = ", ".join(sorted(TRANSITIONS[current])) or "none"
        raise InvalidTransition(
            f"cannot move from {current} to {target}",
            detail=f"from {current} the allowed next statuses are: {allowed}",
            state=current,
        )


def fold(incident_id: str, events: list[HistoryEvent]) -> IncidentState:
    """Rebuild the incident from its history (the only way state is ever produced)."""
    st = IncidentState(incident_id)
    for e in events:
        st.events.append(e)
        if e.to_status:
            st.status = e.to_status
        d = e.data
        t = e.event_type
        if t == "incident_detected":
            st.scenario = d.get("scenario")
        elif t == "severity_changed":
            st.severity, st.severity_reason = d.get("severity"), d.get("reason", "")
        elif t in ("cause_attributed", "cause_declined"):
            st.attribution = dict(d)
            # a generated attribution is not a confirmed cause unless a reviewer supplied it
            st.attribution_confirmed = bool(d.get("confirmed_by"))
        elif t in ("attribution_confirmed", "attribution_corrected"):
            st.attribution = {**st.attribution, **d.get("attribution", {})}
            st.attribution_confirmed = True
        elif t == "plan_proposed":
            st.plan = dict(d)
            st.approvals = set()
        elif t == "plan_edited":
            steps = [d["step"] if s_.get("idempotency_key") == d["original_key"] else s_
                     for s_ in st.plan.get("steps", [])]
            st.plan = {**st.plan, "steps": steps, "edits": [*st.plan.get("edits", []), dict(d)]}
        elif t == "action_approved":
            st.approvals.add(d["idempotency_key"])
        elif t == "action_executed":
            st.executed[d["idempotency_key"]] = d
            st.remediation_attempts += 1
        elif t == "recovery_verified":
            st.verification = dict(d)
            st.budget_consumed = d.get("budget_consumed", st.budget_consumed)
        elif t == "verification_failed":
            st.verification = None
            if d.get("idempotency_key"):
                st.failed_actions.append(d["idempotency_key"])
        elif t == "action_refused" and d.get("permanent"):
            st.refused_actions.append(d.get("idempotency_key", ""))
        elif t == "incident_escalated":
            st.escalations.append(dict(d))
        elif t == "incident_resolved":
            st.closure = dict(d)
        elif t == "incident_reopened":
            if st.closure:
                st.previous_closures.append(st.closure)
            st.closure = None
            st.verification = None
            st.approvals = set()
            st.plan = {}
            st.reopen_count += 1
    return st
