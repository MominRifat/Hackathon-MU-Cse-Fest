"""Safety preview of reverting the attributed or correlated change.

When attribution is declined and the incident waits for a reviewer
(NEEDS_REVIEW), the operator should know before confirming whether a
revert could ever run on its own. The preview runs the real safety chain
against both ways of reverting (live cluster and Git) and changes no state:
it is advice, recorded as such, never an action.
"""
from __future__ import annotations

from dataclasses import dataclass

from chabagan.core.actions import revert_actions
from chabagan.core.attribution import ATTRIBUTED, Attribution
from chabagan.core.safety import SafetyContext, SafetyDecision, SafetyPolicy, evaluate


@dataclass(frozen=True)
class RevertPreview:
    basis: str  # "attributed cause" or "correlated change, awaiting review"
    decisions: tuple[SafetyDecision, ...]

    @property
    def any_automatic(self) -> bool:
        return any(d.may_execute_automatically for d in self.decisions)

    def headline(self) -> str:
        parts = [f"{d.action.action}: {d.verdict}" for d in self.decisions]
        lead = ("If the reviewer confirms this cause, " if self.basis != "attributed cause"
                else "For the attributed cause, ")
        if not self.any_automatic:
            lead += "no revert will run automatically - "
        return lead + "; ".join(parts)


def revert_preview(attribution: Attribution, policy: SafetyPolicy, ctx: SafetyContext) -> RevertPreview | None:
    change = attribution.change
    if change is None:
        return None
    basis = "attributed cause" if attribution.status == ATTRIBUTED else "correlated change, awaiting review"
    related = tuple(c for c in attribution.related_changes if c.change_ref == change.change_ref)
    decisions = tuple(evaluate(action, policy, ctx) for action in revert_actions(change, related))
    return RevertPreview(basis, decisions)
