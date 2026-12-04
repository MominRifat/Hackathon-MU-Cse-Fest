"""Telemetry records the core reasons about (statement Section 10).

Adapters translate fixture, Prometheus or OTLP data into these shapes; the
core never sees a vendor format (Anti-Corruption Layer, Section 19).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Mapping, Optional


@dataclass(frozen=True)
class RequestObservation:
    """One request attempt as seen on the edge request path."""

    id: str
    timestamp: datetime  # timezone-aware
    route: str
    service: str
    outcome: str  # "success" or a failure outcome such as "error"
    attempt_number: int
    is_canary: bool
    mesh_rejected: bool
    latency_ms: Optional[float] = None

    @property
    def is_success(self) -> bool:
        return self.outcome == "success"


@dataclass(frozen=True)
class MetricSample:
    """One metric series value over a window.

    ``name`` is the normalised name (for example ``upstream_rq_pending_overflow``);
    ``source_name`` keeps the name exactly as the telemetry source reported it.
    """

    id: str
    name: str
    labels: Mapping[str, str]
    window_start: datetime
    window_end: datetime
    value: float
    source_name: str = ""
    kind: str = "counter"


@dataclass(frozen=True)
class Window:
    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("window timestamps must carry a UTC offset")
        if self.end <= self.start:
            raise ValueError("window end must be after window start")

    @property
    def seconds(self) -> float:
        return (self.end - self.start).total_seconds()


@dataclass
class TelemetrySet:
    """Everything a scenario supplies for one window."""

    window: Window
    observations: list[RequestObservation] = field(default_factory=list)
    metrics: list[MetricSample] = field(default_factory=list)
