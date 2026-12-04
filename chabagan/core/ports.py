"""Driven ports the core depends on (statement Section 19).

Adapters implement these; the core only sees the Protocols. The Reasoning
port has three adapters: rules (deterministic), llm, and fault (scenario R).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Protocol

from chabagan.core.evidence import LogLine

# Envoy response flags the platform distinguishes (Appendix B, Section 17 item 7).
KNOWN_FLAGS = {"UO", "UH", "UT", "URX", "UC", "RL", "-"}


@dataclass(frozen=True)
class LogReading:
    """How the Reasoning port read one unstructured log line."""

    log_id: str
    flag: Optional[str]  # one of KNOWN_FLAGS, or None when the line does not say
    rationale: str
    reader: str  # "source" (flag present in the record), "rules", "llm", ...

    def __post_init__(self) -> None:
        if self.flag is not None and self.flag not in KNOWN_FLAGS:
            raise ValueError(f"unknown response flag {self.flag!r} from {self.reader}")


class LogInterpreter(Protocol):
    name: str

    def read(self, line: LogLine) -> LogReading:  # pragma: no cover - interface
        ...
