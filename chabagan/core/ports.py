"""Driven ports the core depends on (statement Section 19).

Adapters implement these; the core only sees the Protocols. The Reasoning
port has three adapters: rules (deterministic), llm, and fault (scenario R).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Mapping, Optional, Protocol

from chabagan.core.evidence import LogLine
from chabagan.core.lifecycle import HistoryEvent

if TYPE_CHECKING:  # type hints only; no runtime import cycle
    from chabagan.core.actions import ProposedAction
    from chabagan.core.analysis import ScenarioBundle
    from chabagan.core.model import TelemetrySet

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


@dataclass(frozen=True)
class NewEvent:
    event_type: str
    actor: str
    role: str
    note: str
    data: Mapping[str, Any]
    to_status: Optional[str] = None


@dataclass(frozen=True)
class OutboxMessage:
    """Work or a notification caused by a state change, stored in the same transaction (Transactional Outbox).
    dedupe_key makes enqueueing idempotent: one key is queued once."""

    kind: str  # action.execute | saga.advance | notify
    payload: Mapping[str, Any]
    dedupe_key: str
    available_at: Optional[datetime] = None


@dataclass(frozen=True)
class OutboxRecord:
    id: int
    dedupe_key: str
    stream_id: str
    kind: str
    payload: Mapping[str, Any]
    created: datetime
    available_at: datetime
    attempts: int
    lease_owner: Optional[str]
    status: str  # pending | done | dead
    result: Optional[Mapping[str, Any]] = None


class AuditStore(Protocol):
    """Event store. append() is atomic: the events, their status check and an
    optional idempotency record commit together or not at all."""

    def append(self, incident_id: str, events: list[NewEvent], timestamp: datetime,
               expected_status: Optional[str], idempotency: Optional[tuple[str, Mapping[str, Any]]] = None,
               outbox: tuple[OutboxMessage, ...] | list[OutboxMessage] = ()) -> list[HistoryEvent]: ...

    def load(self, incident_id: str) -> list[HistoryEvent]: ...

    def incident_ids(self) -> list[str]: ...

    def idempotent_outcome(self, key: str) -> Optional[Mapping[str, Any]]: ...

    def next_incident_id(self) -> str: ...

    def healthy(self) -> bool: ...


class Outbox(Protocol):
    """The worker's side of the outbox: lease, complete, retry. It lives in the same store as the history."""

    def claim(self, worker: str, now: datetime, lease_seconds: float, limit: int = 1,
              kinds: Optional[tuple[str, ...]] = None) -> list[OutboxRecord]: ...

    def complete(self, message_id: int, worker: str, result: Mapping[str, Any], now: datetime) -> bool: ...

    def release(self, message_id: int, worker: str, error: str, now: datetime, retry_at: Optional[datetime],
                dead: bool = False) -> None: ...

    def enqueue(self, stream_id: str, messages: list[OutboxMessage], timestamp: datetime) -> None: ...

    def outbox_stats(self, now: datetime) -> dict: ...

    def beat(self, name: str, now: datetime, info: Mapping[str, Any]) -> None: ...

    def heartbeats(self) -> dict[str, tuple[datetime, dict]]: ...


@dataclass(frozen=True)
class Notification:
    """One message to people (on-call, approvers), built by the core from domain events (Observer)."""

    stream_id: str
    kind: str  # approval_needed | escalated | resolved | saga_waiting | alert_firing | alert_cleared ...
    severity: str
    summary: str
    data: Mapping[str, Any]


class Notifier(Protocol):
    name: str

    def send(self, notification: Notification) -> Mapping[str, Any]: ...


class ObservationPending(Exception):
    """Raised by Remediation.observe when the indicator cannot be judged yet (hold not elapsed, too
    little traffic). Distinct from a failure to read telemetry."""


@dataclass(frozen=True)
class ApplyResult:
    applied: bool
    before: Optional[str]
    after: Optional[str]
    note: str
    simulated: bool = True


class Remediation(Protocol):
    """Applies an action (simulated cluster or Git pull request) and observes the result."""

    name: str

    def apply(self, action: "ProposedAction", dry_run: bool = False) -> ApplyResult: ...

    def observe(self, seconds: float) -> "TelemetrySet": ...


class RemediationFactory(Protocol):
    """Builds the remediation target for one incident and replays what was already
    applied to it (from the history), so a restart sees the same world."""

    def __call__(self, bundle: "ScenarioBundle", applied: list[Mapping[str, Any]]) -> Remediation: ...


class ScenarioSource(Protocol):
    """Where an incident's telemetry comes from (fixtures, or the OTel stack in Part II)."""

    def load(self, scenario_id: str) -> "ScenarioBundle": ...  # raises NotFound

    def list(self) -> list[Mapping[str, Any]]: ...


class Clock(Protocol):
    def now(self) -> datetime: ...


# ---------------------------------------------------------------- Reasoning port for the agent (R15)


@dataclass(frozen=True)
class ReasoningRequest:
    """What the model is shown. Untrusted text (logs, commit messages, span attributes) travels as data,
    each item tagged with its evidence id and any input-guardrail flag."""

    incident_id: str
    role: str  # triage | planner | executor | verifier
    state: Mapping[str, Any]
    allowed_actions: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    untrusted: tuple[Mapping[str, Any], ...] = ()


@dataclass(frozen=True)
class ReasoningOutput:
    raw: str  # must parse as one JSON object; the output guardrail decides
    tokens_in: int
    tokens_out: int
    model: str
    tokens_estimated: bool = False


class ReasoningUnavailable(Exception):
    """The model cannot be reached: preserve the input, record the failure, route to manual review."""


class Reasoner(Protocol):
    name: str

    def propose(self, request: ReasoningRequest) -> ReasoningOutput: ...
