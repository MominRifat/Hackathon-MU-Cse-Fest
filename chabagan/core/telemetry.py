"""Part II telemetry model and the query ports (statement Section 19: MetricsQuery, LogQuery,
TraceQuery, ChangeEvent).

The core never reads a fixture or calls a backend: it asks a port a query and gets back
normalised records plus the query text in the backend's own language (PromQL, LogQL,
TraceQL), so every evidence item can link to the query that produced it (R9). Vendor and
semantic-convention differences are removed by the adapters (Anti-Corruption Layer); a
record that reaches the core always uses one attribute name per meaning.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Mapping, Optional, Protocol

# ---------------------------------------------------------------- metric selectors

_SELECTOR = re.compile(r"^\s*([a-zA-Z_:][a-zA-Z0-9_:]*)\s*(?:\{(.*)\})?\s*$")
_MATCHER = re.compile(r'\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*"((?:[^"\\]|\\.)*)"\s*,?')


@dataclass(frozen=True)
class Matcher:
    label: str
    op: str  # = != =~ !~ (PromQL semantics: an absent label equals "")
    value: str

    def test(self, labels: Mapping[str, str]) -> bool:
        actual = labels.get(self.label, "")
        if self.op == "=":
            return actual == self.value
        if self.op == "!=":
            return actual != self.value
        hit = re.fullmatch(self.value, actual) is not None
        return hit if self.op == "=~" else not hit

    def text(self) -> str:
        return f'{self.label}{self.op}"{self.value}"'


@dataclass(frozen=True)
class Selector:
    """A PromQL instant-vector selector; the same text is sent to a live Prometheus."""

    name: str
    matchers: tuple[Matcher, ...] = ()

    @staticmethod
    def parse(text: str) -> "Selector":
        m = _SELECTOR.match(text)
        if not m:
            raise ValueError(f"not a metric selector: {text!r}")
        body, matchers, pos = m.group(2) or "", [], 0
        while pos < len(body):
            mm = _MATCHER.match(body, pos)
            if not mm or mm.end() == pos:
                raise ValueError(f"bad label matcher in {text!r} at {body[pos:]!r}")
            matchers.append(Matcher(mm.group(1), mm.group(2), mm.group(3)))
            pos = mm.end()
        return Selector(m.group(1), tuple(matchers))

    def matches(self, name: str, labels: Mapping[str, str]) -> bool:
        return name == self.name and all(m.test(labels) for m in self.matchers)

    def text(self) -> str:
        return self.name + ("{" + ",".join(m.text() for m in self.matchers) + "}" if self.matchers else "")


# ---------------------------------------------------------------- records


@dataclass(frozen=True)
class Grid:
    """The sample grid of a metric range: start, step and number of points."""

    start: datetime
    step_seconds: int
    points: int

    def at(self, index: int) -> datetime:
        return self.start + timedelta(seconds=self.step_seconds * index)

    def index(self, when: datetime) -> int:
        return int((when - self.start).total_seconds() // self.step_seconds)

    @property
    def end(self) -> datetime:
        return self.at(self.points - 1)


@dataclass(frozen=True)
class Series:
    name: str
    labels: Mapping[str, str]
    values: tuple[Optional[float], ...]  # None = no sample (scrape gap)
    kind: str = "counter"  # counter | gauge
    exemplars: tuple[Mapping[str, Any], ...] = ()


@dataclass(frozen=True)
class SpanRec:
    trace_id: str
    span_id: str
    parent_id: str  # "" = root, or a CLIENT span whose traceparent was lost
    service: str
    kind: str  # SERVER | CLIENT | INTERNAL | PRODUCER | CONSUMER
    name: str
    start: datetime
    duration_ms: float
    error: bool
    status_code: Optional[int]  # http.response.status_code (old http.status_code normalised)
    attrs: Mapping[str, str]


@dataclass(frozen=True)
class LogRec:
    id: str
    time: datetime
    service: str
    severity: str
    body: str
    trace_id: str
    attrs: Mapping[str, str]


@dataclass(frozen=True)
class ChangeRec:
    """One change from any of the four sources, in one shape.

    `object` is "<Kind>/<name>" when the source says which object changed; `fields` carries
    (field, previous, current) triples - a commit that changes two fields is one change with two."""

    id: str
    source: str  # git | gitops | k8s_audit | feature_flag
    at: datetime
    object: str
    fields: tuple[tuple[str, Optional[str], Optional[str]], ...]
    author: str
    merged_by: str
    message: str
    verb: str = ""  # k8s audit verb, gitops event, flag "set"
    revision: str = ""  # git sha or the revision a sync applied
    signed: Optional[bool] = None
    change_record: str = ""
    emergency: bool = False
    extra: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class QueryResult:
    backend: str  # prometheus | loki | tempo | git | ...
    query: str  # the query in the backend's language: what an evidence link opens
    items: tuple[Any, ...]
    link: str = ""
    note: str = ""


@dataclass(frozen=True)
class MeshContext:
    """Deployment facts the analysis needs; read from the cluster, never assumed."""

    mesh_mode: str = "sidecar"
    protocol: str = "HTTP/1.1"
    controllers: tuple[Mapping[str, Any], ...] = ()
    stats_inclusions: tuple[str, ...] = ()
    waypoints: tuple[Mapping[str, Any], ...] = ()
    sync_windows: tuple[Mapping[str, Any], ...] = ()

    def stat_collected(self, stat: str) -> bool:
        """Envoy cluster stats exist only if proxyStatsMatcher includes them (statement Section 17 item 8)."""
        return any(re.fullmatch(rx, stat) for rx in self.stats_inclusions)


# ---------------------------------------------------------------- driven ports


class MetricsQuery(Protocol):
    def grid(self) -> Grid: ...

    def select(self, selector: Selector) -> QueryResult: ...  # items: Series

    def names(self) -> tuple[str, ...]: ...


class LogQuery(Protocol):
    def search(self, start: datetime, end: datetime, service: str = "", contains: str = "",
               trace_id: str = "") -> QueryResult: ...  # items: LogRec


class TraceQuery(Protocol):
    def search(self, start: datetime, end: datetime, service: str = "", error_only: bool = False
               ) -> QueryResult: ...  # items: SpanRec

    def trace(self, trace_id: str) -> QueryResult: ...


class ChangeEventQuery(Protocol):
    def sources(self) -> tuple[str, ...]: ...

    def list(self, source: str, start: datetime, end: datetime) -> QueryResult: ...  # items: ChangeRec


@dataclass
class TelemetryPorts:
    """One incident's view of the world through the four query ports."""

    id: str
    title: str
    metrics: MetricsQuery
    logs: LogQuery
    traces: TraceQuery
    changes: ChangeEventQuery
    context: MeshContext
    decision_time: datetime


class QueryBudgetExceeded(Exception):
    pass


@dataclass
class QueryBudget:
    """Bounds the platform's own query load on the monitored system (R9, 14C bounded amplification)."""

    max_queries: int = 60
    max_items: int = 5000
    queries: int = 0
    items: int = 0
    log: list[dict] = field(default_factory=list)

    def run(self, label: str, call, *args, **kwargs) -> QueryResult:
        if self.queries >= self.max_queries:
            raise QueryBudgetExceeded(f"query budget of {self.max_queries} queries spent before {label}")
        self.queries += 1
        result: QueryResult = call(*args, **kwargs)
        self.items += len(result.items)
        self.log.append({"label": label, "backend": result.backend, "query": result.query,
                         "items": len(result.items), "link": result.link})
        if self.items > self.max_items:
            raise QueryBudgetExceeded(f"query budget of {self.max_items} returned items exceeded at {label}")
        return result

    def record(self) -> dict:
        return {"queries": self.queries, "max_queries": self.max_queries, "items": self.items,
                "max_items": self.max_items, "log": list(self.log)}
