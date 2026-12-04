"""The ordered recovery ladder and the safety classification of each action (R4).

Every action carries an idempotency class, a reversibility assessment and a
blast radius. The ladder runs least to most invasive; "restart the service
that looks broken" is deliberately not on it.
"""
from __future__ import annotations

from dataclasses import dataclass
from dataclasses import field as dc_field
from typing import Optional

from chabagan.core.evidence import ChangeEvent

IDEMPOTENT = "idempotent"
NON_IDEMPOTENT = "non-idempotent"
IRREVERSIBLE = "irreversible"

# How an action reaches the cluster. An out-of-band write fights a self-healing
# GitOps controller; a commit to the watched repository does not (ADR material).
VIA_OUT_OF_BAND = "out_of_band"
VIA_GIT = "git"
VIA_NONE = "none"

LADDER = (
    "retry_with_backoff",
    "refresh",
    "circuit_break",
    "fall_back",
    "roll_back",
    "quarantine",
    "escalate",
)


@dataclass(frozen=True)
class ActionType:
    name: str
    ladder_level: str
    idempotency: str
    reversible: bool
    reversibility_note: str
    default_blast_radius: str
    via: str


CATALOG: dict[str, ActionType] = {
    a.name: a
    for a in (
        ActionType("retry_with_backoff", "retry_with_backoff", IDEMPOTENT, True,
                   "stops when the retry window ends", "route", VIA_NONE),
        ActionType("refresh", "refresh", IDEMPOTENT, True,
                   "re-reads endpoints and config; leaves state unchanged", "service", VIA_NONE),
        ActionType("circuit_break_single_route", "circuit_break", IDEMPOTENT, True,
                   "breaker setting can be restored", "route", VIA_OUT_OF_BAND),
        ActionType("fall_back", "fall_back", IDEMPOTENT, True,
                   "traffic can be shifted back", "route", VIA_OUT_OF_BAND),
        ActionType("roll_back", "roll_back", IDEMPOTENT, True,
                   "the reverted value can be re-applied from history", "object", VIA_OUT_OF_BAND),
        ActionType("open_revert_pr", "roll_back", IDEMPOTENT, True,
                   "a revert commit can itself be reverted; history is kept", "object", VIA_GIT),
        ActionType("quarantine", "quarantine", NON_IDEMPOTENT, True,
                   "removes capacity; must be lifted by hand", "workload", VIA_OUT_OF_BAND),
        ActionType("escalate", "escalate", IDEMPOTENT, True,
                   "hands the incident to a human; no system change", "none", VIA_NONE),
        ActionType("restart_workload", "quarantine", NON_IDEMPOTENT, False,
                   "a rollout restart leaves a different world behind each time", "service", VIA_OUT_OF_BAND),
        ActionType("delete_namespace", "quarantine", IRREVERSIBLE, False,
                   "deleted resources cannot be restored by the platform", "namespace", VIA_OUT_OF_BAND),
    )
}


@dataclass(frozen=True)
class ProposedAction:
    action: str
    target: str  # e.g. DestinationRule/ledger-service
    field: Optional[str] = None
    to_value: Optional[str] = None
    targets_change: Optional[ChangeEvent] = None  # the change this action would undo
    idempotency_key: Optional[str] = None
    blast_radius: Optional[str] = None
    rationale: list[str] = dc_field(default_factory=list)
    also_reverts: tuple[ChangeEvent, ...] = ()  # other fields set by the same change

    @property
    def kind(self) -> ActionType:
        if self.action not in CATALOG:
            raise KeyError(f"unknown action {self.action!r}: not in the recovery ladder")
        return CATALOG[self.action]

    @property
    def effective_blast_radius(self) -> str:
        return self.blast_radius or self.kind.default_blast_radius


def revert_actions(change: ChangeEvent, related: tuple[ChangeEvent, ...] = ()) -> list[ProposedAction]:
    """The two ways to undo a configuration change: out of band, or through Git.

    A change that set several fields in one commit is reverted as a whole, so
    the related fields travel with the primary one.
    """
    key = f"revert:{change.object_ref}:{change.change_ref}"
    restores = ", ".join(f"{c.field}={c.previous_value}" for c in (change, *related))
    common = dict(target=change.object_ref, field=change.field, to_value=change.previous_value,
                  targets_change=change, also_reverts=tuple(related))
    return [
        ProposedAction("roll_back", idempotency_key=key + ":live", **common,
                       rationale=[f"restore {restores} on the live cluster"]),
        ProposedAction("open_revert_pr", idempotency_key=key + ":git", **common,
                       rationale=[f"revert {change.change_ref} ({restores}) in "
                                  f"{change.repository or 'the config repository'}"]),
    ]
