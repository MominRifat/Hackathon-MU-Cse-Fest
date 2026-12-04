"""The safety chain (statement Section 19, Figure 10): a Chain of Responsibility.

human-recency -> emergency -> self-heal ownership -> sync window -> idempotency
-> blast radius -> autonomy level -> approval

Every guard runs and reports; nothing short-circuits, so the operator sees
every reason at once. A guard says PASS, NEEDS_APPROVAL (a named human must
approve this exact action) or REFUSE (no approval makes it safe; escalate).
Adding a guard means adding a class to GUARDS - existing guards do not change.
The model cannot override this chain; it only ever receives its verdict.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Mapping, Optional, Protocol

from chabagan.core.actions import IDEMPOTENT, VIA_GIT, VIA_OUT_OF_BAND, ProposedAction
from chabagan.core.evidence import ChangeEvent, EvidenceSet, ScenarioContext
from chabagan.core.model import MetricSample

PASS = "pass"
NEEDS_APPROVAL = "needs_approval"
REFUSE = "refuse"

AUTONOMY_LEVELS = ("L0", "L1", "L2", "L3")


@dataclass(frozen=True)
class SafetyPolicy:
    """From configuration (config/slo.yaml safety, config/agent.yaml autonomy)."""

    human_change_hold_minutes: float = 30
    emergency_pattern: str = r"^EMERGENCY-"
    bot_author_patterns: tuple[str, ...] = ("bot@", "-bot", "system:serviceaccount", "ci@")
    autonomy_per_action: Mapping[str, str] = field(default_factory=dict)
    default_autonomy: str = "L1"
    kill_switch: bool = False
    narrow_blast_radii: tuple[str, ...] = ("route", "object", "service", "none")


@dataclass(frozen=True)
class SafetyContext:
    now: datetime
    human_principals: tuple[str, ...] = ()
    controllers: tuple[Mapping[str, Any], ...] = ()
    metrics: tuple[MetricSample, ...] = ()
    evidence: Optional[EvidenceSet] = None
    approvals: tuple[str, ...] = ()  # idempotency keys a named human approved


@dataclass(frozen=True)
class GuardResult:
    guard: str
    verdict: str
    reason: str
    evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class SafetyDecision:
    action: ProposedAction
    results: tuple[GuardResult, ...]

    @property
    def refused(self) -> tuple[GuardResult, ...]:
        return tuple(r for r in self.results if r.verdict == REFUSE)

    @property
    def needs_approval(self) -> tuple[GuardResult, ...]:
        return tuple(r for r in self.results if r.verdict == NEEDS_APPROVAL)

    @property
    def verdict(self) -> str:
        if self.refused:
            return REFUSE
        if self.needs_approval:
            return NEEDS_APPROVAL
        return PASS

    @property
    def may_execute_automatically(self) -> bool:
        return self.verdict == PASS

    def summary(self) -> str:
        if self.verdict == REFUSE:
            return "REFUSED by " + ", ".join(f"{r.guard} ({r.reason})" for r in self.refused)
        if self.verdict == NEEDS_APPROVAL:
            return "HELD for human approval: " + "; ".join(f"{r.guard}: {r.reason}" for r in self.needs_approval)
        return "may run within guardrails"


class Guard(Protocol):
    name: str

    def check(self, action: ProposedAction, policy: SafetyPolicy, ctx: SafetyContext) -> GuardResult: ...


# --------------------------------------------------------------------------- helpers


def is_human(author: Optional[str], policy: SafetyPolicy, ctx: SafetyContext) -> tuple[bool, str]:
    if not author:
        return False, "no author recorded"
    if author in ctx.human_principals:
        return True, f"{author} is a declared human principal"
    lowered = author.lower()
    for pattern in policy.bot_author_patterns:
        if pattern in lowered:
            return False, f"{author} matches bot/service-account pattern '{pattern}'"
    if "(platform)" in lowered:
        return False, f"{author} is this platform"
    return True, f"{author} is a named person (not a bot or service account)"


def _age(change: ChangeEvent, now: datetime) -> timedelta:
    return now - change.committed_at


def _fmt_age(delta: timedelta) -> str:
    minutes = int(delta.total_seconds() // 60)
    return f"{minutes} min" if minutes < 120 else f"{minutes // 60} h {minutes % 60} min"


def controllers_from_metrics(metrics: tuple[MetricSample, ...] | list[MetricSample]) -> list[dict[str, Any]]:
    """Discover GitOps controllers from telemetry, e.g. argocd_app_info{self_heal="true", path="infra/mesh"}."""
    found = []
    for m in metrics:
        if m.name.endswith("_app_info") and m.value > 0 and "path" in m.labels:
            found.append({
                "name": m.name[: -len("_app_info")],
                "app": m.labels.get("app"),
                "path": m.labels["path"],
                "auto_sync": m.labels.get("auto_sync") == "true",
                "self_heal": m.labels.get("self_heal") == "true",
                "source": m.id,
            })
    return found


def merge_controllers(declared: tuple[Mapping[str, Any], ...],
                      discovered: list[dict[str, Any]]) -> tuple[Mapping[str, Any], ...]:
    """Declared facts plus telemetry; telemetry showing self-heal on wins (fail safe)."""
    merged: dict[tuple, dict[str, Any]] = {}
    for c in list(declared) + discovered:
        key = (c.get("name"), c.get("path"))
        entry = merged.setdefault(key, {})
        self_heal = bool(entry.get("self_heal")) or bool(c.get("self_heal"))
        entry.update({k: v for k, v in c.items() if v is not None})
        entry["self_heal"] = self_heal
    return tuple(merged.values())


def owning_controllers(change: Optional[ChangeEvent], ctx: SafetyContext) -> list[Mapping[str, Any]]:
    """Controllers whose watched path covers the changed object's repository/path."""
    if change is None:
        return []
    owned = []
    for c in ctx.controllers:
        path = str(c.get("path", ""))
        repo = change.repository or ""
        if path and (repo == path or repo.startswith(path.rstrip("/") + "/") or
                     (change.path or "").startswith(path)):
            owned.append(c)
    return owned


def controller_evidence(name: str, ctx: SafetyContext) -> tuple[str, ...]:
    ids = [m.id for m in ctx.metrics if m.name.startswith(f"{name}_")]
    if ctx.evidence is not None:
        ids += [ln.id for ln in ctx.evidence.logs if name in ln.service or "out-of-band" in ln.message]
    return tuple(ids)


# --------------------------------------------------------------------------- guards


class HumanRecencyGuard:
    name = "human-recency"

    def check(self, action, policy, ctx):
        change = action.targets_change
        if change is None:
            return GuardResult(self.name, PASS, "the action does not undo a recorded change")
        human, why = is_human(change.author, policy, ctx)
        age = _age(change, ctx.now)
        hold = timedelta(minutes=policy.human_change_hold_minutes)
        if human and age < hold:
            return GuardResult(self.name, NEEDS_APPROVAL,
                               f"{change.author} changed {change.object_ref} {_fmt_age(age)} ago "
                               f"(at {change.committed_at.isoformat()}), inside the "
                               f"{policy.human_change_hold_minutes:g}-minute hold; {why}", (change.id,))
        return GuardResult(self.name, PASS,
                           f"change is {_fmt_age(age)} old" + ("" if human else f"; {why}"), (change.id,))


class EmergencyGuard:
    name = "emergency"

    def check(self, action, policy, ctx):
        change = action.targets_change
        if change is None:
            return GuardResult(self.name, PASS, "no change targeted")
        matched = re.search(policy.emergency_pattern, change.message or "") is not None
        note = ""
        if change.declared_emergency is not None and change.declared_emergency != matched:
            note = f" (the record's is_emergency={change.declared_emergency} disagrees; the declared pattern decides)"
        if matched:
            return GuardResult(self.name, NEEDS_APPROVAL,
                               f"commit message matches the declared emergency pattern "
                               f"'{policy.emergency_pattern}': \"{change.message[:80]}\"{note}", (change.id,))
        hint = ""
        if re.search(r"\b(hotfix|mitigat|emergency|incident)\b", change.message or "", re.I):
            hint = f"; message \"{change.message[:60]}\" hints at intent but does not match the declared pattern"
        return GuardResult(self.name, PASS, "no declared emergency" + hint + note, (change.id,))


class SelfHealGuard:
    name = "self-heal-ownership"

    def check(self, action, policy, ctx):
        owners = [c for c in owning_controllers(action.targets_change, ctx) if c.get("self_heal")]
        if not owners:
            return GuardResult(self.name, PASS, "no self-healing controller owns the target")
        c = owners[0]
        name = str(c.get("name", "controller"))
        ev = controller_evidence(name, ctx)
        if action.kind.via == VIA_OUT_OF_BAND:
            window = _active_deny_window(c, ctx.now)
            if window:
                return GuardResult(self.name, PASS,
                                   f"{name} owns {c.get('path')} but sync window '{window}' is active: "
                                   f"self-heal will not revert during it", ev)
            return GuardResult(self.name, REFUSE,
                               f"{name} (app {c.get('app')}, self-heal on {c.get('path')}) reverts out-of-band "
                               f"changes within {c.get('revert_within_seconds', '?')} s; Git still holds the bad "
                               f"value, so a live fix would flap. Use a revert through Git instead", ev)
        if action.kind.via == VIA_GIT:
            return GuardResult(self.name, PASS,
                               f"{name} will apply the revert itself from Git; no controller fight", ev)
        return GuardResult(self.name, PASS, "the action does not write mesh configuration", ev)


def _active_deny_window(controller: Mapping[str, Any], now: datetime) -> Optional[str]:
    for w in controller.get("sync_windows", []) or []:
        if w.get("kind") != "deny":
            continue
        start, end = w.get("start"), w.get("end")
        try:
            if start and end and datetime.fromisoformat(start) <= now <= datetime.fromisoformat(end):
                return str(w.get("name", f"{start}-{end}"))
        except ValueError:
            continue
    return None


class SyncWindowGuard:
    name = "sync-window"

    def check(self, action, policy, ctx):
        if action.kind.via != VIA_GIT:
            return GuardResult(self.name, PASS, "not a Git-applied action")
        for c in owning_controllers(action.targets_change, ctx):
            window = _active_deny_window(c, ctx.now)
            if window:
                return GuardResult(self.name, NEEDS_APPROVAL,
                                   f"deny sync window '{window}' on {c.get('name')}: a merged revert will not "
                                   f"sync until it ends; a human must choose to wait or override")
        return GuardResult(self.name, PASS, "no deny sync window is active")


class IdempotencyGuard:
    name = "idempotency"

    def check(self, action, policy, ctx):
        if not action.idempotency_key:
            return GuardResult(self.name, REFUSE, "no idempotency key: a replay could apply the effect twice")
        kind = action.kind
        if kind.idempotency != IDEMPOTENT or not kind.reversible:
            return GuardResult(self.name, NEEDS_APPROVAL,
                               f"{action.action} is {kind.idempotency}, "
                               f"{'reversible' if kind.reversible else 'not reversible'}: {kind.reversibility_note}")
        return GuardResult(self.name, PASS, f"{kind.idempotency} and reversible: {kind.reversibility_note}")


class BlastRadiusGuard:
    name = "blast-radius"

    def check(self, action, policy, ctx):
        radius = action.effective_blast_radius
        if radius in policy.narrow_blast_radii:
            return GuardResult(self.name, PASS, f"blast radius limited to one {radius}")
        return GuardResult(self.name, NEEDS_APPROVAL, f"blast radius is a whole {radius}")


class AutonomyGuard:
    name = "autonomy-level"

    def check(self, action, policy, ctx):
        if policy.kill_switch:
            return GuardResult(self.name, REFUSE, "kill switch is on: every incident is at L0 (observe only)")
        level = policy.autonomy_per_action.get(action.action, policy.default_autonomy)
        if level not in AUTONOMY_LEVELS:
            return GuardResult(self.name, REFUSE, f"unknown autonomy level {level!r} for {action.action}")
        if level == "L0":
            return GuardResult(self.name, REFUSE, f"{action.action} is at L0: observe and explain only")
        if level in ("L1", "L2"):
            return GuardResult(self.name, NEEDS_APPROVAL,
                               f"{action.action} is at {level}: a named human must approve this exact action")
        return GuardResult(self.name, PASS, f"{action.action} is at L3: may run within guardrails")


class ApprovalGuard:
    """Last link: turns NEEDS_APPROVAL into PASS only for an explicit approval of this exact action."""

    name = "approval"

    def check(self, action, policy, ctx):
        if action.idempotency_key and action.idempotency_key in ctx.approvals:
            return GuardResult(self.name, PASS, "a named human approved this exact action")
        return GuardResult(self.name, PASS, "no approval recorded (only needed if another guard asks)")


GUARDS: tuple[Guard, ...] = (
    HumanRecencyGuard(), EmergencyGuard(), SelfHealGuard(), SyncWindowGuard(),
    IdempotencyGuard(), BlastRadiusGuard(), AutonomyGuard(), ApprovalGuard(),
)


def build_context(scenario: ScenarioContext, metrics: list[MetricSample], evidence: EvidenceSet,
                  approvals: tuple[str, ...] = (), now: Optional[datetime] = None) -> SafetyContext:
    if now is None and scenario.decision_time is None:
        raise ValueError("a decision time is required to judge the age of a change")
    return SafetyContext(
        now=now or scenario.decision_time,
        human_principals=scenario.human_principals,
        controllers=merge_controllers(scenario.controllers, controllers_from_metrics(metrics)),
        metrics=tuple(metrics),
        evidence=evidence,
        approvals=approvals,
    )


def evaluate(action: ProposedAction, policy: SafetyPolicy, ctx: SafetyContext,
             guards: tuple[Guard, ...] = GUARDS) -> SafetyDecision:
    results = [g.check(action, policy, ctx) for g in guards]
    approved = bool(action.idempotency_key and action.idempotency_key in ctx.approvals)
    if approved:  # approval satisfies NEEDS_APPROVAL, never REFUSE
        results = [GuardResult(r.guard, PASS, r.reason + " [approved]", r.evidence_ids)
                   if r.verdict == NEEDS_APPROVAL else r for r in results]
    return SafetyDecision(action, tuple(results))
