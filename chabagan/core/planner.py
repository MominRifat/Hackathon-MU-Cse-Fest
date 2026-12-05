"""R4: build a remediation plan from the ordered recovery ladder.

Input is the (reviewer-confirmed) attribution from R2 and the blast radius
from R3. Each candidate action is chosen for the failure *mechanism*, placed
on its ladder level, ordered least to most invasive, and run through the
safety chain. The plan always ends with "escalate to a human".

What the plan never does:
- offer "restart the service that looks broken" (restart_workload is never proposed);
- treat an action as safe because an earlier run succeeded (every step is re-evaluated);
- propose an action without an idempotency class and a reversibility assessment
  (ProposedAction.kind raises for anything outside the catalogue);
- re-offer an action that already failed verification, or one that would set the
  same value that already failed (that is how scenario H escalates instead of looping).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from typing import Iterable, Optional

from chabagan.core.actions import LADDER, ProposedAction, revert_actions
from chabagan.core.attribution import KIND_CONFIG, KIND_UPSTREAM, KIND_WORKLOAD, Attribution
from chabagan.core.blast import BlastRadius
from chabagan.core.safety import NEEDS_APPROVAL, PASS, REFUSE, SafetyContext, SafetyDecision, SafetyPolicy, evaluate

_SUBSET = re.compile(r"subsets\[(?P<name>[^\]]+)\]")


@dataclass(frozen=True)
class PlanStep:
    order: int
    decision: SafetyDecision

    @property
    def action(self) -> ProposedAction:
        return self.decision.action


@dataclass(frozen=True)
class Plan:
    plan_id: str
    steps: tuple[PlanStep, ...]
    skipped: tuple[str, ...]  # why earlier candidates were left out (failed before, refused before)

    @property
    def primary(self) -> Optional[PlanStep]:
        """The first step a human or the platform would actually take (not escalate)."""
        for step in self.steps:
            if step.action.action != "escalate":
                return step
        return None

    @property
    def outcome(self) -> str:
        """What the plan means for the incident: execute, await approval, or escalate."""
        p = self.primary
        if p is None or p.decision.verdict == REFUSE:
            return "escalate"
        if p.decision.verdict == NEEDS_APPROVAL:
            return "await_approval"
        return "execute"

    def step(self, idempotency_key: str) -> Optional[PlanStep]:
        return next((s for s in self.steps if s.action.idempotency_key == idempotency_key), None)


def _ladder_rank(action: ProposedAction) -> int:
    return LADDER.index(action.kind.ladder_level)


def _escalate(attribution: Attribution, incident_ref: str) -> ProposedAction:
    return ProposedAction("escalate", target="on-call", idempotency_key=f"escalate:{incident_ref}",
                          blast_radius="none",
                          rationale=[f"hand over to a human with the evidence bundle: {attribution.summary}"])


def candidates(attribution: Attribution, blast: Optional[BlastRadius]) -> list[ProposedAction]:
    """Mechanism-specific actions, before safety and ordering."""
    out: list[ProposedAction] = []
    change = attribution.change
    if attribution.kind == KIND_CONFIG and change is not None:
        subset = _SUBSET.search(change.field or "")
        if subset:  # a failing subset (canary): shift traffic off it first, then undo the change
            route = change.object_ref
            out.append(ProposedAction(
                "fall_back", target=route, field=f"route weight to subset {subset.group('name')}", to_value="0",
                idempotency_key=f"fall_back:{route}:{subset.group('name')}", blast_radius="route",
                rationale=[f"send the {subset.group('name')} subset's traffic to the stable subset; "
                           f"failures are confined to it"]))
        related = tuple(c for c in attribution.related_changes if c.change_ref == change.change_ref)
        out.extend(revert_actions(change, related))
    elif attribution.kind == KIND_WORKLOAD and attribution.workload:
        pod = attribution.workload
        out.append(ProposedAction(
            "quarantine", target=f"Pod/{pod}", field="readiness (removed from endpoints)", to_value="isolated",
            idempotency_key=f"quarantine:{pod}", blast_radius="workload",
            rationale=[f"take only {pod} out of rotation; the other replicas serve the traffic",
                       "the service itself is not named as the cause, so it is not restarted"]))
    elif attribution.kind == KIND_UPSTREAM and attribution.target_service:
        svc = attribution.target_service
        out.append(ProposedAction(
            "circuit_break_single_route", target=f"route to {svc}", field="outlier/circuit breaker",
            to_value="open on 5xx", idempotency_key=f"circuit_break:{svc}", blast_radius="route",
            rationale=[f"stop retries from multiplying load on a failing {svc}; "
                       "the upstream must be fixed by its owner"]
            + ([f"amplifier: {attribution.amplifier.object_ref} {attribution.amplifier.field}"]
               if attribution.amplifier else [])))
    return out


def plan_id_for(incident_ref: str, revision: int) -> str:
    digest = hashlib.sha1(f"{incident_ref}:{revision}".encode()).hexdigest()[:4].upper()
    return f"PLAN-{revision:03d}-{digest}"


def build_plan(attribution: Attribution, blast: Optional[BlastRadius], policy: SafetyPolicy, ctx: SafetyContext,
               incident_ref: str, revision: int = 1, failed: Iterable[ProposedAction] = (),
               refused_keys: Iterable[str] = (), reopen_count: int = 0) -> Plan:
    failed = list(failed)
    failed_keys = {a.idempotency_key for a in failed}
    failed_outcomes = {(a.target, a.field, a.to_value) for a in failed}
    refused = set(refused_keys)
    chosen: list[ProposedAction] = []
    skipped: list[str] = []
    for action in candidates(attribution, blast):
        if reopen_count > 0:
            action = replace(action, idempotency_key=f"{action.idempotency_key}:r{reopen_count}")
        if action.idempotency_key in failed_keys:
            skipped.append(f"{action.action} ({action.idempotency_key}) already failed verification")
        elif (action.target, action.field, action.to_value) in failed_outcomes:
            skipped.append(f"{action.action} would set {action.field}={action.to_value} on {action.target}, "
                           "which already failed to recover the indicator")
        elif action.idempotency_key in refused:
            skipped.append(f"{action.action} ({action.idempotency_key}) was refused by the safety chain")
        else:
            chosen.append(action)
    chosen.sort(key=_ladder_rank)  # stable: equal levels keep their candidate order
    chosen.append(_escalate(attribution, incident_ref))
    steps = tuple(PlanStep(i + 1, evaluate(a, policy, ctx)) for i, a in enumerate(chosen))
    return Plan(plan_id_for(incident_ref, revision), steps, tuple(skipped))


__all__ = ["Plan", "PlanStep", "build_plan", "candidates", "plan_id_for", "PASS", "NEEDS_APPROVAL", "REFUSE"]
