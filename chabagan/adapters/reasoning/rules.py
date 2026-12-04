"""Deterministic Reasoning adapter: reads proxy log lines with a phrase table.

This is the fallback that keeps the workflow usable when the language model
is unavailable (statement Section 7). It only knows the phrases listed here;
anything else is returned as "not understood", never guessed.
"""
from __future__ import annotations

import json

from chabagan.core.evidence import LogLine
from chabagan.core.ports import LogReading

# Ordered: the first phrase found wins. Envoy wording (Appendix B, Section 17 items 7-8).
PHRASES: tuple[tuple[str, str, str], ...] = (
    ("reset reason: overflow", "UO", "Envoy reset the request because a connection-pool/pending limit overflowed"),
    ("no healthy upstream", "UH", "no healthy host left in the upstream cluster"),
    ("retry exhausted", "URX", "the retry limit was exhausted"),
    ("local_rate_limited", "RL", "the local rate limiter shed the request"),
    ("connection termination", "UC", "the upstream connection was terminated"),
    ("upstream request timeout", "UT", "the request hit its deadline"),
    ("upstream returned 503", "-", "the upstream itself answered 503"),
)


class RulesLogInterpreter:
    name = "rules"

    def read(self, line: LogLine) -> LogReading:
        if line.response_flags:
            return LogReading(line.id, line.response_flags, "response_flags present in the access log", "source")
        text = line.message.lower()
        try:  # proxy libraries emit JSON inside the message
            payload = json.loads(line.message)
            if isinstance(payload, dict):
                text = " ".join(str(v) for v in payload.values()).lower()
        except (ValueError, TypeError):
            pass
        for phrase, flag, why in PHRASES:
            if phrase in text:
                return LogReading(line.id, flag, f"matched '{phrase}': {why}", self.name)
        return LogReading(line.id, None, "no known proxy phrase in this line", self.name)
