"""Deterministic Reasoner: what a careful operator would do next, as a JSON proposal.

Keeps the agent usable without a model (statement Section 7); its output goes
through exactly the same guardrails as a model's.
"""
from __future__ import annotations

import json

from chabagan.core.ports import ReasoningOutput, ReasoningRequest


class RulesReasoner:
    name = "rules"

    def propose(self, request: ReasoningRequest) -> ReasoningOutput:
        s = request.state
        a = s.get("attribution") or {}
        ev = a.get("evidence") or {}
        evidence = [i for i in (ev.get("metrics") or [])[:2] + (ev.get("logs") or [])[:1] + (ev.get("spans") or [])[:1]
                    if i in request.evidence_ids]
        status = s["status"]
        if status in ("NEEDS_REVIEW", "ATTRIBUTED") and not s.get("attribution_confirmed"):
            if a.get("change_event") and a.get("object"):
                q = (f"Is {a['object']} {a['field']} {a['previous_value']} -> {a['current_value']} "
                     f"(change {a['change_event']}) the cause? Confirm it, or name the change or dependency to pursue.")
            elif a.get("workload"):
                q = f"Confirm that the fault is confined to {a['workload']}, or name another cause."
            else:
                q = "Which change or dependency should be investigated? " + "; ".join(
                    (a.get("unresolved") or []) + (a.get("missing_evidence") or []))
            out = {"action": "ask_operator", "question": q, "evidence": evidence,
                   "reasoning_summary": "a generated attribution is not a confirmed cause; asking one question"}
        elif status in ("ATTRIBUTED", "PLANNING"):
            out = {"action": "propose_plan", "evidence": evidence,
                   "reasoning_summary": f"cause confirmed: {(a.get('summary') or '')[:160]}; build the ladder plan"}
        elif status == "AWAITING_APPROVAL" and s.get("pending_now_allowed"):
            step = next(p for p in s.get("plan", []) if p["idempotency_key"] == s.get("pending_approval"))
            out = {"action": step["action"], "target": step["target"], "field": step["field"],
                   "to_value": step["to_value"], "evidence": evidence,
                   "reasoning_summary": "a human changed the autonomy level: this step may now run within guardrails"}
        elif status == "AWAITING_APPROVAL":
            out = {"action": "wait", "reason": f"approval pending for {s.get('pending_approval')}",
                   "reasoning_summary": "the next step needs a named human's approval"}
        elif status == "EXECUTING":
            plan = s.get("plan") or []
            step = next((p for p in plan if p["idempotency_key"] in (s.get("approved") or [])), None) \
                or next((p for p in plan if p["verdict"] == "pass" and p["action"] != "escalate"), None)
            if step is None:
                out = {"action": "wait", "reason": "no approved step to execute"}
            else:
                out = {"action": step["action"], "target": step["target"], "field": step["field"],
                       "to_value": step["to_value"], "ladder_level": step["ladder_level"], "evidence": evidence,
                       "reasoning_summary": f"execute the approved {step['action']} on {step['target']}"}
        elif status == "VERIFYING":
            out = ({"action": "wait", "reason": "recovery verified; closure is a human act"} if s.get("verification")
                   else {"action": "verify", "reasoning_summary": "observe the indicator over the hold period"})
        else:
            out = {"action": "stop", "reason": f"nothing to do in {status}"}
        raw = json.dumps(out)
        prompt = json.dumps({"state": s, "untrusted": list(request.untrusted)}, default=str)
        return ReasoningOutput(raw, len(prompt) // 4, len(raw) // 4, "rules", tokens_estimated=True)
