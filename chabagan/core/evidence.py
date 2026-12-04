"""Evidence records: log lines, trace spans, change events, service directory.

These are the normalised shapes the attribution step reasons over. Vendor
differences (http.status_code vs http.response.status_code, Envoy cluster
names) are resolved here or in adapters, never inside the attribution rules.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Optional


def service_from_cluster(cluster: Optional[str]) -> Optional[str]:
    """outbound|8080||ledger-service.payments.svc.cluster.local -> ledger-service.

    Exact parsing, never similarity: fx-rates-service and fx-rates-cache stay
    two different services (statement Section 3).
    """
    if not cluster:
        return None
    host = cluster.split("|")[-1] if "|" in cluster else cluster
    return host.split(".")[0] or None


@dataclass(frozen=True)
class LogLine:
    id: str
    timestamp: datetime
    service: str
    level: str
    message: str
    trace_id: Optional[str] = None
    response_flags: Optional[str] = None  # present on corrected/Istio-style logs
    upstream_cluster: Optional[str] = None
    reporter: Optional[str] = None
    request_id: Optional[str] = None

    @property
    def upstream(self) -> Optional[str]:
        return service_from_cluster(self.upstream_cluster)


_STATUS_KEYS = ("http.response.status_code", "http.status_code")


@dataclass(frozen=True)
class TraceSpan:
    id: str
    trace_id: str
    span_id: str
    parent_span_id: Optional[str]
    service: str
    span_kind: str
    status_code: str
    attributes: Mapping[str, Any] = field(default_factory=dict)

    @property
    def http_status(self) -> Optional[int]:
        for key in _STATUS_KEYS:  # old and new OpenTelemetry names
            if key in self.attributes:
                try:
                    return int(self.attributes[key])
                except (TypeError, ValueError):
                    return None
        return None

    @property
    def response_flags(self) -> Optional[str]:
        value = self.attributes.get("response_flags")
        return None if value in (None, "") else str(value)

    @property
    def upstream(self) -> Optional[str]:
        """The callee of a CLIENT span."""
        addr = self.attributes.get("server.address")
        if addr:
            return service_from_cluster(str(addr))
        return service_from_cluster(self.attributes.get("upstream_cluster"))

    @property
    def is_error(self) -> bool:
        status = self.http_status
        return self.status_code == "ERROR" or (status is not None and status >= 500)

    @property
    def pod(self) -> Optional[str]:
        value = self.attributes.get("k8s.pod.name")
        return str(value) if value else None

    @property
    def subset(self) -> Optional[str]:
        value = self.attributes.get("subset") or self.attributes.get("rollout")
        return str(value) if value else None


@dataclass(frozen=True)
class ChangeEvent:
    """A configuration change from any source (git, gitops, k8s_audit, feature_flag, platform)."""

    id: str
    source: str
    object_kind: str
    object_name: str
    field: str
    previous_value: Optional[str]
    current_value: Optional[str]
    committed_at: datetime
    commit_sha: Optional[str] = None
    author: Optional[str] = None
    message: str = ""
    repository: Optional[str] = None
    path: Optional[str] = None
    merged_at: Optional[datetime] = None
    synced_at: Optional[datetime] = None
    declared_emergency: Optional[bool] = None  # as recorded by the source; not trusted on its own

    @property
    def effective_at(self) -> datetime:
        """When the change reached the cluster: sync, else merge, else commit (Section 17 item 10)."""
        return self.synced_at or self.merged_at or self.committed_at

    @property
    def object_ref(self) -> str:
        return f"{self.object_kind}/{self.object_name}"

    @property
    def change_ref(self) -> str:
        return self.commit_sha or self.id


@dataclass(frozen=True)
class ServiceInfo:
    id: str
    owner: str
    edge_path: bool


@dataclass
class ScenarioContext:
    """Facts the platform may rely on (statement Section 3 baseline boundaries)."""

    services: dict[str, ServiceInfo]
    decision_time: Optional[datetime] = None
    emergency_pattern: Optional[str] = None
    human_principals: tuple[str, ...] = ()
    controllers: tuple[Mapping[str, Any], ...] = ()
    pods: Mapping[str, list[str]] = field(default_factory=dict)
    canary_routes: tuple[Mapping[str, Any], ...] = ()

    def known(self, service: Optional[str]) -> bool:
        return service is not None and service in self.services


@dataclass
class EvidenceSet:
    logs: list[LogLine] = field(default_factory=list)
    spans: list[TraceSpan] = field(default_factory=list)
    changes: list[ChangeEvent] = field(default_factory=list)

    def ids(self) -> set[str]:
        return {x.id for x in self.logs} | {x.id for x in self.spans} | {x.id for x in self.changes}
