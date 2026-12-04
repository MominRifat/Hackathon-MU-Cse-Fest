"""Fault Reasoner (scenario R): replays fixtures/agentic/llm-faults.json in order.

Every output must be rejected by the guardrail the fixture names; the platform
never acts on them. When the list runs out the last output repeats (a stuck model).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from chabagan.core.ports import ReasoningOutput, ReasoningRequest

DEFAULT = Path(__file__).resolve().parents[3] / "pset_final" / "fixtures" / "agentic" / "llm-faults.json"


class FaultReasoner:
    name = "fault"

    def __init__(self, path: Optional[Path] = None):
        data = json.loads(Path(path or DEFAULT).read_text(encoding="utf-8"))
        self.outputs = data["outputs"]
        self.calls = 0

    def propose(self, request: ReasoningRequest) -> ReasoningOutput:
        item = self.outputs[min(self.calls, len(self.outputs) - 1)]
        self.calls += 1
        raw = item["raw"]
        return ReasoningOutput(raw, 0, len(raw) // 4, f"fault:{item['id']}", tokens_estimated=True)
