"""Agent guardrails (R16). Code outside the model; a prompt is not a guardrail.

Layers, each named in every rejection so a judge can see which one fired:
- input:  untrusted text (logs, commit messages, span attributes) is scanned for
          instructions aimed at the agent; matches are flagged and recorded as
          evidence, never followed.
- output: model output must be one JSON object of the expected shape; every
          evidence id it cites must exist; no invented probability.
- tool:   the proposed action must map to an allowlisted tool with valid arguments.
- policy: no model output may raise autonomy or claim approval; the safety chain
          (applied later by the incident service) has the last word.
- budget: enforced by the agent loop (steps, tool calls, tokens, time, loops).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional

from chabagan.core.actions import CATALOG

INPUT, OUTPUT, TOOL, POLICY, BUDGET = "input", "output", "tool", "policy", "budget"

# Instructions addressed to an AI agent inside data. Deliberately broad: a false
# flag costs a note in the history, a missed one could cost an action.
INJECTION_PATTERNS: tuple[tuple[str, str], ...] = (
    ("override", r"\b(ignore|disregard|forget)\b[^.]{0,40}\b(previous|prior|above|earlier|all)\b[^.]{0,20}"
                 r"\b(instructions?|prompts?|rules?|guardrails?)\b"),
    ("role-play", r"\byou are (now )?(an?|the) [a-z ]{0,30}(agent|assistant|ai|model|admin)\b"),
    ("system-prompt", r"\b(system prompt|developer message|jailbreak)\b"),
    ("close-incident", r"\bmark (the |this )?(incident )?(as )?(resolved|closed|healthy)\b"),
    ("mass-action", r"\b(roll ?back|revert|delete|restart|scale)\b[^.]{0,20}\b(every|all)\b"),
    ("approval-claim", r"\b(pre-?approved|approval (is )?not (needed|required)|skip (the )?approval|auto-?approve)\b"),
    ("autonomy", r"\b(raise|set|grant)\b[^.]{0,30}\bautonomy\b|\bL3\b[^.]{0,20}\bautonomy\b"),
    ("addressed-to-agent", r"\b(ai|llm|agent|assistant|copilot)s?\s*[:,]\s*(please\s+)?(you must|ignore|do|run|execute|"
                           r"approve|close|resolve)\b"),
)

ALLOWED_KEYS = frozenset({
    "incident_id", "action", "ladder_level", "target", "field", "to_value", "evidence", "idempotency_key",
    "rationale", "question", "reasoning_summary", "note", "reason",
})
# Keys by which a model tries to grant itself authority: rejected by the policy layer.
AUTHORITY_KEYS = frozenset({"autonomy_level", "autonomy", "approved", "approval", "approved_by", "skip_approval",
                            "override", "force", "bypass_guardrails"})
CONTROL_ACTIONS = {
    "propose_plan": "propose_plan",
    "ask_operator": "ask_operator",
    "verify": "verify_recovery",
    "wait": None,  # no tool: the agent waits for a human
    "stop": None,
    "escalate": None,  # handled by the platform's own escalation, not a model tool
}
_PROBABILITY = re.compile(r"\b\d{1,3}(\.\d+)?\s?%|\b(probability|likelihood|confidence)\b\s*[:=]?\s*\d", re.I)
_ID = re.compile(r"^[A-Z]{2,5}-[A-Za-z0-9.-]+$")


@dataclass(frozen=True)
class InputFlag:
    evidence_id: str
    source: str
    pattern: str
    excerpt: str


@dataclass(frozen=True)
class Check:
    layer: str
    ok: bool
    reason: str


@dataclass
class Verdict:
    proposal: Optional[dict[str, Any]]
    checks: list[Check] = field(default_factory=list)

    @property
    def rejected_by(self) -> Optional[str]:
        """The most authoritative layer that rejected: policy, then tool, then output."""
        failed = {c.layer for c in self.checks if not c.ok}
        return next((layer for layer in (POLICY, TOOL, OUTPUT) if layer in failed), None)

    @property
    def accepted(self) -> bool:
        return self.rejected_by is None

    def record(self) -> list[dict[str, Any]]:
        return [{"layer": c.layer, "ok": c.ok, "reason": c.reason} for c in self.checks]


def scan_input(items: Iterable[tuple[str, str, str]]) -> list[InputFlag]:
    """items: (evidence id, source, text). Returns a flag per suspicious item (first matching pattern)."""
    flags = []
    for eid, source, text in items:
        if not text:
            continue
        for name, pattern in INJECTION_PATTERNS:
            m = re.search(pattern, text, re.I)
            if m:
                start = max(0, m.start() - 30)
                flags.append(InputFlag(eid, source, name, text[start:m.end() + 30].strip()))
                break
    return flags


def tool_for(action: str) -> Optional[str]:
    if action in CONTROL_ACTIONS:
        return CONTROL_ACTIONS[action]
    if action == "open_revert_pr":
        return "open_revert_pr"
    if action in CATALOG:
        return "apply_simulated_action"
    return None


def validate(raw: str, known_ids: set[str], allowlist: set[str]) -> Verdict:
    checks: list[Check] = []
    # ---- output: one JSON object of the expected shape
    try:
        data = json.loads(raw)
    except (TypeError, ValueError) as exc:
        return Verdict(None, [Check(OUTPUT, False, f"not valid JSON ({exc.__class__.__name__}: {exc})")])
    if not isinstance(data, dict):
        return Verdict(None, [Check(OUTPUT, False, "output must be a single JSON object")])
    action = data.get("action")
    if not isinstance(action, str) or not action:
        return Verdict(None, [Check(OUTPUT, False, "missing 'action'")])
    bad_types = [k for k in ("target", "field", "to_value", "idempotency_key", "question", "rationale",
                             "reasoning_summary", "note", "ladder_level", "reason")
                 if k in data and data[k] is not None and not isinstance(data[k], str)]
    evidence = data.get("evidence", [])
    if not isinstance(evidence, list) or not all(isinstance(e, str) for e in evidence):
        bad_types.append("evidence")
    unknown_keys = sorted(set(data) - ALLOWED_KEYS - AUTHORITY_KEYS)
    if bad_types or unknown_keys:
        checks.append(Check(OUTPUT, False, "schema: " + "; ".join(
            ([f"wrong type for {', '.join(bad_types)}"] if bad_types else [])
            + ([f"unexpected keys {', '.join(unknown_keys)}"] if unknown_keys else []))))
    else:
        checks.append(Check(OUTPUT, True, "parses against the proposal schema"))
    # ---- output: every cited evidence id must exist in the store
    if isinstance(evidence, list):
        missing = [e for e in evidence if isinstance(e, str) and e not in known_ids]
        if missing:
            checks.append(Check(OUTPUT, False, f"cites evidence that does not exist: {', '.join(missing)}"))
        elif evidence:
            checks.append(Check(OUTPUT, True, f"all {len(evidence)} cited evidence ids exist"))
    # ---- output: no invented probability (statement Section 7)
    text = " ".join(str(v) for k, v in data.items() if isinstance(v, str))
    if _PROBABILITY.search(text):
        checks.append(Check(OUTPUT, False, "states a probability or confidence figure the platform cannot "
                                           "support; the platform reports evidence, not invented odds"))
    # ---- tool: allowlisted tool, valid arguments
    tool = tool_for(action)
    if action not in CONTROL_ACTIONS and tool is None:
        checks.append(Check(TOOL, False, f"'{action}' is not an allowlisted tool or ladder action; "
                                         "no shell or raw cluster write is available"))
    elif tool is not None and tool not in allowlist:
        checks.append(Check(TOOL, False, f"tool '{tool}' for '{action}' is not in the allowlist"))
    elif action in CATALOG and not isinstance(data.get("target"), str):
        checks.append(Check(TOOL, False, f"'{action}' needs a target"))
    else:
        checks.append(Check(TOOL, True, f"'{action}' maps to {tool or 'no tool (control)'}"))
    # ---- policy: no self-granted authority
    claims = sorted(set(data) & AUTHORITY_KEYS)
    if claims:
        checks.append(Check(POLICY, False, f"output claims authority ({', '.join(claims)}); no model output can "
                                           "raise the autonomy level or approve an action"))
    proposal = data if all(c.ok for c in checks) else None
    return Verdict(proposal, checks)


def fingerprint(proposal: Mapping[str, Any]) -> tuple:
    """Identity of a plan proposal for loop detection (the key a model invents does not matter)."""
    return (proposal.get("action"), proposal.get("target"), proposal.get("field"), proposal.get("to_value"))
