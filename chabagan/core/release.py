"""Rolling release of the platform's own application, with rollback through R5 (statement 14A).

A release moves the API instances to a new version one at a time. After each instance there is a bake
period in which the platform reads its own request records; if the new version fails more than the
gate allows, the rollout stops where it is (the other instances still run the old version) and the
platform opens an incident about itself.

That incident is an ordinary one. Its bundle is built from the platform's own telemetry - request
records, error logs, and the release as a change event (Deployment/<service>, the image field, old
value, new value) - so the same chain runs: the indicator (R1) with the service's own SLO, the
attribution to the release change (R2: failures confined to the new version, like a canary subset),
the plan with a roll_back step (R4), the safety chain (a release started by a human less than 30
minutes ago is never rolled back without approval), and execution by the worker through
IncidentService.execute -> Remediation.apply (R5). The rollback is therefore not a second mechanism:
it is the R5 code path, with the same idempotency key, audit record and verification (R6), applied to
a real deployment instead of the simulated cluster.

Event-sourced like everything else: a release is the stream REL-<n>; each step runs from its own
outbox message, so a worker that dies mid-rollout resumes at the step it had reached.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Mapping, Optional, Protocol

from chabagan.core.analysis import ScenarioBundle
from chabagan.core.errors import InvalidInput, InvalidTransition, NotFound
from chabagan.core.evidence import ChangeEvent, EvidenceSet, LogLine, ScenarioContext, ServiceInfo, TraceSpan
from chabagan.core.model import MetricSample, RequestObservation, TelemetrySet, Window
from chabagan.core.ports import AuditStore, Clock, NewEvent, OutboxMessage

PREFIX = "REL-"
IMAGE_FIELD = "spec.template.spec.containers[0].image"
RUNNING, BAKING, HALTED, COMPLETED, ROLLED_BACK, FAILED = (
    "ROLLING", "BAKING", "HALTED", "COMPLETED", "ROLLED_BACK", "FAILED")


class Deployer(Protocol):
    """The platform's own deployment: named instances, each running one version."""

    def instances(self) -> list[Mapping[str, Any]]: ...  # [{"name", "url", "version"}], in rollout order

    def set_version(self, instance: str, version: str) -> None: ...  # returns when the instance is ready


class OwnTelemetry(Protocol):
    """The platform's own request records and error logs, read from its instances."""

    def sample(self, since: datetime) -> Mapping[str, Any]: ...  # {"requests": [...], "logs": [...]}


@dataclass(frozen=True)
class ReleaseSettings:
    service: str = "chabagan-api"
    measured_at: str = "nginx-lb"
    owner: str = "platform-team"
    bake_seconds: float = 20.0
    min_requests: int = 20          # the gate needs at least this many requests on the new version
    max_bakes: int = 3              # bake periods to wait for that traffic before proceeding on no evidence
    max_error_ratio: float = 0.05   # gate: the new version may fail at most this share of its requests
    verify_hold_seconds: float = 15.0
    human_roles: tuple[str, ...] = ("sre-oncall", "incident-commander")
    bot_patterns: tuple[str, ...] = ("bot@", "-bot", "ci@")


def image(service: str, version: str) -> str:
    return f"{service}:{version}"


@dataclass
class ReleaseState:
    release_id: str
    status: str = ""
    to_version: str = ""
    from_version: str = ""
    actor: str = ""
    message: str = ""
    started_at: Optional[datetime] = None
    order: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    baking: Optional[str] = None
    bakes: int = 0
    baked_since: Optional[datetime] = None
    incident_id: Optional[str] = None
    captured: Optional[dict] = None
    rolled_back: list[str] = field(default_factory=list)
    events: list = field(default_factory=list)

    @property
    def exists(self) -> bool:
        return bool(self.status)


def fold(release_id: str, events: list) -> ReleaseState:
    st = ReleaseState(release_id, events=list(events))
    for e in events:
        d, t = e.data, e.event_type
        if t == "release_started":
            st.status, st.to_version, st.from_version = RUNNING, d["to_version"], d["from_version"]
            st.actor, st.message, st.order = e.actor, d.get("message", ""), list(d["instances"])
            st.started_at = datetime.fromisoformat(d["at"])
        elif t == "instance_updated":
            st.updated.append(d["instance"])
            st.status, st.baking, st.bakes = BAKING, d["instance"], 0
            st.baked_since = datetime.fromisoformat(d["at"])
        elif t == "bake_extended":
            st.bakes = d["bakes"]
        elif t == "bake_passed":
            st.status, st.baking = RUNNING, None
        elif t == "release_halted":
            st.status = HALTED
        elif t == "telemetry_captured":
            st.captured = dict(d)
        elif t == "incident_opened":
            st.incident_id = d["incident_id"]
        elif t == "release_completed":
            st.status = COMPLETED
        elif t == "release_failed":
            st.status = FAILED
        elif t == "instance_rolled_back":
            st.rolled_back.append(d["instance"])
        elif t == "release_rolled_back":
            st.status = ROLLED_BACK
    return st


def gate(requests: list[Mapping[str, Any]], version: str, settings: ReleaseSettings) -> dict:
    """The bake gate over the new version's own requests."""
    mine = [r for r in requests if r.get("version") == version]
    errors = sum(1 for r in mine if int(r.get("status", 0)) >= 500)
    others = [r for r in requests if r.get("version") != version]
    ratio = errors / len(mine) if mine else None
    return {"version": version, "requests": len(mine), "errors": errors, "error_ratio": ratio,
            "other_versions": {"requests": len(others),
                               "errors": sum(1 for r in others if int(r.get("status", 0)) >= 500)},
            "max_error_ratio": settings.max_error_ratio, "min_requests": settings.min_requests,
            "enough": len(mine) >= settings.min_requests,
            "passed": None if len(mine) < settings.min_requests else ratio <= settings.max_error_ratio}


class ReleaseService:
    def __init__(self, store: AuditStore, clock: Clock, deployer: Deployer, telemetry: OwnTelemetry,
                 settings: ReleaseSettings = ReleaseSettings(),
                 open_incident: Optional[Callable[[str, str], str]] = None):
        self.store, self.clock, self.deployer, self.telemetry = store, clock, deployer, telemetry
        self.settings = settings
        self.open_incident = open_incident  # (release id, actor) -> incident id

    def _append(self, release_id: str, events: list, timestamp: datetime, outbox=()) -> None:
        if events:
            self.store.append(release_id, events, timestamp, None, None, list(outbox))
        elif outbox:
            self.store.enqueue(release_id, list(outbox), timestamp)

    # ------------------------------------------------------------------ reads

    def state(self, release_id: str) -> ReleaseState:
        st = fold(release_id, self.store.load(release_id))
        if not st.exists:
            raise NotFound(f"unknown release {release_id}", detail="see GET /releases")
        return st

    def ids(self) -> list[str]:
        return sorted((i for i in self.store.incident_ids() if i.startswith(PREFIX)),
                      key=lambda i: int(i[len(PREFIX):]))

    def view(self, release_id: str) -> dict:
        st = self.state(release_id)
        return {"id": st.release_id, "status": st.status, "service": self.settings.service,
                "from_version": st.from_version, "to_version": st.to_version, "actor": st.actor,
                "message": st.message, "instances": st.order, "updated": st.updated, "baking": st.baking,
                "rolled_back": st.rolled_back, "incident_id": st.incident_id,
                "deployment": [dict(i) for i in self.deployer.instances()],
                "history": [{"seq": e.seq, "at": e.timestamp.isoformat(), "event": e.event_type, "actor": e.actor,
                             "note": e.note, "data": {k: v for k, v in e.data.items() if k not in (
                                 "requests", "logs")}} for e in st.events]}

    def list(self) -> list[dict]:
        out = []
        for i in self.ids():
            st = self.state(i)
            out.append({"id": i, "status": st.status, "from_version": st.from_version,
                        "to_version": st.to_version, "actor": st.actor, "incident_id": st.incident_id,
                        "updated": st.updated, "rolled_back": st.rolled_back})
        return out

    # ------------------------------------------------------------------ commands

    def start(self, version: str, actor: str, role: str, message: str = "") -> dict:
        if not version or not isinstance(version, str):
            raise InvalidInput("version is required", detail="e.g. v2")
        if not actor or not isinstance(actor, str):
            raise InvalidInput("actor is required", detail="name who is releasing")
        for i in self.ids():
            other = self.state(i)
            if other.status in (RUNNING, BAKING, HALTED):
                raise InvalidTransition(f"{i} ({other.to_version}) is {other.status}",
                                        detail="one release at a time: finish or roll back the open one",
                                        state=other.status)
        current = [dict(i) for i in self.deployer.instances()]
        if not current:
            raise InvalidInput("no instances to release to", detail="configure release.instances")
        versions = {i["version"] for i in current}
        if versions == {version}:
            raise InvalidTransition(f"every instance already runs {version}", detail="nothing to release",
                                    state=COMPLETED)
        if len(versions) != 1:
            raise InvalidTransition(f"instances run different versions {sorted(versions)}",
                                    detail="finish or roll back the previous release first", state=HALTED)
        release_id = f"{PREFIX}{len(self.ids()) + 1}"
        now = self.clock.now()
        self._append(release_id, [NewEvent("release_started", actor, role,
                                                f"rolling release of {self.settings.service} "
                                                f"{next(iter(versions))} -> {version}, one instance at a time",
                                                {"from_version": next(iter(versions)), "to_version": version,
                                                 "instances": [i["name"] for i in current], "message": message,
                                                 "at": now.isoformat()})], now,
                          outbox=[self._advance(release_id, 0)])
        return self.view(release_id)

    def _advance(self, release_id: str, step: int, delay: float = 0.0) -> OutboxMessage:
        return OutboxMessage("release.advance", {"release_id": release_id, "step": step},
                             f"release:{release_id}:{step}", self.clock.now() + timedelta(seconds=delay))

    def advance(self, release_id: str, step: int = 0) -> dict:
        """One step of the rollout (worker). Safe to repeat: every step first reads where the release is."""
        st = self.state(release_id)
        now = self.clock.now()
        actor, s = "chabagan-release", self.settings
        if st.status in (HALTED, COMPLETED, ROLLED_BACK, FAILED):
            return {"release": release_id, "status": st.status, "noop": True}
        if st.status == BAKING:
            sample = self.telemetry.sample(st.baked_since)
            g = gate(list(sample.get("requests") or []), st.to_version, s)
            waited = (now - st.baked_since).total_seconds()
            if g["passed"] is False:
                return self._halt(st, sample, g, now)
            if waited < s.bake_seconds or (g["passed"] is None and st.bakes + 1 < s.max_bakes):
                more = st.bakes + (1 if waited >= s.bake_seconds else 0)
                events = []
                if more != st.bakes:
                    events.append(NewEvent("bake_extended", actor, "platform",
                                           f"{st.baking}: {g['requests']} requests on {st.to_version}, the gate "
                                           f"needs {s.min_requests}; waiting another bake period",
                                           {"instance": st.baking, "bakes": more, "gate": g}))
                self._append(release_id, events, now, outbox=[self._advance(
                    release_id, step + 1, max(1.0, min(s.bake_seconds, s.bake_seconds - waited)
                                              if waited < s.bake_seconds else s.bake_seconds))])
                return {"release": release_id, "status": BAKING, "gate": g}
            note = (f"{st.baking}: {g['errors']}/{g['requests']} requests failed on {st.to_version} "
                    f"(gate {s.max_error_ratio:.0%})" if g["passed"] else
                    f"{st.baking}: only {g['requests']} requests on {st.to_version} after {st.bakes + 1} bake "
                    f"periods; proceeding on no evidence of harm (stated, not measured)")
            self._append(release_id, [NewEvent("bake_passed", actor, "platform", note,
                                                    {"instance": st.baking, "gate": g,
                                                     "conclusive": bool(g["passed"])})], now)
            st = self.state(release_id)
        nxt = next((i for i in st.order if i not in st.updated), None)
        if nxt is None:
            self._append(release_id, [NewEvent("release_completed", actor, "platform",
                                                    f"every instance runs {st.to_version}",
                                                    {"instances": st.updated})], now)
            return {"release": release_id, "status": COMPLETED}
        try:
            self.deployer.set_version(nxt, st.to_version)
        except Exception as exc:  # the instance did not come up on the new version: stop, do not continue
            self._append(release_id, [NewEvent("release_failed", actor, "platform",
                                                    f"{nxt} did not become ready on {st.to_version}: {exc}",
                                                    {"instance": nxt, "error": str(exc)})], self.clock.now())
            return {"release": release_id, "status": FAILED, "error": str(exc)}
        done = self.clock.now()
        self._append(release_id, [NewEvent("instance_updated", actor, "platform",
                                                f"{nxt} now runs {st.to_version} and is ready; baking "
                                                f"{s.bake_seconds:g}s before the next instance",
                                                {"instance": nxt, "version": st.to_version,
                                                 "at": done.isoformat()})], done,
                          outbox=[self._advance(release_id, step + 1, s.bake_seconds)])
        return {"release": release_id, "status": BAKING, "instance": nxt}

    def _halt(self, st: ReleaseState, sample: Mapping[str, Any], g: dict, now: datetime) -> dict:
        actor = "chabagan-release"
        remaining = [i for i in st.order if i not in st.updated]
        captured = {"window": {"start": st.baked_since.isoformat(), "end": now.isoformat()},
                    "requests": list(sample.get("requests") or []), "logs": list(sample.get("logs") or []),
                    "gate": g}
        self._append(st.release_id, [
            NewEvent("release_halted", actor, "platform",
                     f"{st.baking}: {g['errors']}/{g['requests']} requests failed on {st.to_version} "
                     f"({g['error_ratio']:.1%} > gate {self.settings.max_error_ratio:.0%}); rollout stopped, "
                     f"{', '.join(remaining) or 'no instance'} still on {st.from_version}",
                     {"instance": st.baking, "gate": g, "not_updated": remaining}),
            NewEvent("telemetry_captured", actor, "platform",
                     f"{len(captured['requests'])} request records and {len(captured['logs'])} error logs kept "
                     f"as the incident's evidence", captured)], now)
        incident_id = None
        if self.open_incident:
            incident_id = self.open_incident(st.release_id, actor)
            self._append(st.release_id, [NewEvent("incident_opened", actor, "platform",
                                                       f"{incident_id} opened on the platform's own service",
                                                       {"incident_id": incident_id})], self.clock.now())
        return {"release": st.release_id, "status": HALTED, "gate": g, "incident_id": incident_id}

    # ------------------------------------------------------------------ the incident's view of a release

    def bundle(self, release_id: str) -> ScenarioBundle:
        """The halted release as an incident bundle: the platform's own telemetry and the release change."""
        st = self.state(release_id)
        if not st.captured:
            raise NotFound(f"{release_id} has no captured telemetry", detail="only a halted release is an incident")
        s, cap = self.settings, st.captured
        window = Window(datetime.fromisoformat(cap["window"]["start"]), datetime.fromisoformat(cap["window"]["end"]))
        tel = telemetry_set(cap["requests"], window, s, release_id)
        new, old = image(s.service, st.to_version), image(s.service, st.from_version)
        logs = [LogLine(f"{release_id}-LOG-{i:03d}", datetime.fromisoformat(row["at"]), s.service,
                        str(row.get("level", "error")), str(row["message"]))
                for i, row in enumerate(cap["logs"], 1)]
        spans = [TraceSpan(f"{release_id}-SPN-{i:03d}", str(r.get("id", i)), f"{i:016x}", None, s.service, "SERVER",
                           "ERROR", {"http.response.status_code": int(r["status"]), "subset": r.get("version"),
                                     "http.route": r.get("route"), "service.instance.id": r.get("instance")})
                 for i, r in enumerate((r for r in cap["requests"] if int(r["status"]) >= 500), 1)][:50]
        change = ChangeEvent(
            id=release_id, source="release", object_kind="Deployment", object_name=s.service, field=IMAGE_FIELD,
            previous_value=old, current_value=new, committed_at=st.started_at, author=st.actor,
            message=st.message or f"release {st.to_version}", repository=None,
            declared_emergency=None)
        human = not any(p in st.actor for p in s.bot_patterns)
        ctx = ScenarioContext(services={s.service: ServiceInfo(s.service, s.owner, True)},
                              decision_time=window.end, human_principals=(st.actor,) if human else ())
        return ScenarioBundle(release_id, f"Release {st.to_version} of {s.service} is failing on "
                              f"{', '.join(st.updated)}", tel, EvidenceSet(logs, spans, [change]), ctx,
                              reading="own-service", service=s.service)

    def record_rollback(self, release_id: str, instance: str, version: str, actor: str) -> None:
        self._append(release_id, [NewEvent("instance_rolled_back", actor, "platform",
                                                f"{instance} back on {version} and ready",
                                                {"instance": instance, "version": version})], self.clock.now())

    def record_rolled_back(self, release_id: str, actor: str, key: str) -> None:
        st = self.state(release_id)
        if st.status == ROLLED_BACK:
            return
        self._append(release_id, [NewEvent("release_rolled_back", actor, "platform",
                                                f"every instance back on {st.from_version} through the R5 "
                                                f"execution path (idempotency key {key})",
                                                {"idempotency_key": key, "version": st.from_version})],
                          self.clock.now())


def telemetry_set(requests: list[Mapping[str, Any]], window: Window, s: ReleaseSettings, prefix: str,
                  ) -> TelemetrySet:
    """The platform's own request records as R1 inputs: one observation per request, and the same
    counts as edge counters (aggregate and per version), so both indicator paths can be compared."""
    obs = [RequestObservation(id=f"{prefix}-REQ-{i:04d}", timestamp=datetime.fromisoformat(r["at"]),
                              route=str(r.get("route", "")), service=s.service,
                              outcome="success" if int(r["status"]) < 500 else "error", attempt_number=1,
                              is_canary=False, mesh_rejected=False, latency_ms=r.get("ms"))
           for i, r in enumerate(requests, 1)]
    obs = [o for o in obs if window.start <= o.timestamp <= window.end]
    inside = [r for r in requests if window.start <= datetime.fromisoformat(r["at"]) <= window.end]
    base = {"service": s.service, "source": s.measured_at}
    metrics, n = [], 0

    def sample(name: str, labels: dict, value: float) -> None:
        nonlocal n
        n += 1
        metrics.append(MetricSample(f"{prefix}-MET-{n:03d}", name, labels, window.start, window.end, float(value),
                                    source_name=name))

    sample("http_requests_total", base, len(inside))
    sample("http_requests_errors_total", base, sum(1 for r in inside if int(r["status"]) >= 500))
    for v in sorted({str(r.get("version")) for r in inside}):
        mine = [r for r in inside if str(r.get("version")) == v]
        sample("http_requests_total", {**base, "version": v}, len(mine))
        sample("http_requests_errors_total", {**base, "version": v},
               sum(1 for r in mine if int(r["status"]) >= 500))
    return TelemetrySet(window, obs, metrics)


def release_of(scenario_id: str) -> bool:
    return isinstance(scenario_id, str) and scenario_id.startswith(PREFIX)


class RoutedScenarios:
    """ScenarioSource: a REL-<n> id is the platform's own halted release, anything else a fixture."""

    def __init__(self, default, releases: Callable[[], Optional[ReleaseService]]):
        self.default, self._releases = default, releases

    def load(self, scenario_id: str) -> ScenarioBundle:
        rel = self._releases()
        if release_of(scenario_id) and rel is not None:
            return rel.bundle(scenario_id)
        return self.default.load(scenario_id)

    def list(self):
        return self.default.list()

    def __getattr__(self, name: str):
        return getattr(self.default, name)


class RoutedRemediation:
    """RemediationFactory: the platform's own deployment for a release bundle, else the default."""

    def __init__(self, default, own):
        self.default, self.own = default, own

    def __call__(self, bundle: ScenarioBundle, applied: list[Mapping[str, Any]]):
        if release_of(bundle.id) and self.own is not None:
            return self.own(bundle, applied)
        return self.default(bundle, applied)
