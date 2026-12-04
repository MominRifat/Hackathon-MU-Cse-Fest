"""The LLM behind a circuit breaker, falling back to the deterministic rules reasoner (Section 19).

An LLM outage opens the breaker after a few failures; while it is open the platform does not wait
on the model at all, uses the rules reasoner, and labels the output so the trajectory and the UI
show degraded mode. Other adapters (telemetry, Git, notifier) have their own breakers and are not
blocked. The fallback's output goes through exactly the same guardrails as the model's.
"""
from __future__ import annotations

from dataclasses import replace

from chabagan.core.ports import ReasoningOutput, ReasoningRequest, ReasoningUnavailable
from chabagan.core.resilience import BackendUnavailable, CircuitBreaker


class BreakerReasoner:
    def __init__(self, primary, fallback, breaker: CircuitBreaker):
        self.primary = primary
        self.fallback = fallback
        self.breaker = breaker
        self.name = primary.name
        self.fallbacks = 0
        self.last_reason = ""

    def propose(self, request: ReasoningRequest) -> ReasoningOutput:
        try:
            return self.breaker.call(lambda: self.primary.propose(request), retries=0)
        except (BackendUnavailable, ReasoningUnavailable) as exc:
            self.fallbacks += 1
            self.last_reason = str(exc)
            out = self.fallback.propose(request)
            return replace(out, model=f"{self.fallback.name} (degraded: {self.primary.name} unavailable - {exc})"[:200])

    def status(self) -> dict:
        return {"primary": self.primary.name, "fallback": self.fallback.name, "fallbacks": self.fallbacks,
                "last_reason": self.last_reason, "breaker": self.breaker.record(),
                "degraded": self.breaker.state != "closed"}
