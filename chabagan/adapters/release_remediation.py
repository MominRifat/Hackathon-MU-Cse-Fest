"""Remediation port for the platform's own deployment (statement 14A).

IncidentService.execute does not know this adapter exists: for an incident about a halted release it is
handed the same ProposedAction it would hand the simulated cluster, and `roll_back` here moves real
instances back to the previous version, one at a time. Results are not labelled simulated.

`observe` is the R6 verification: the platform's own request records since the rollback finished. It
refuses to answer before the hold has elapsed or before there is enough traffic to judge, so a rollback
is never called a recovery on the strength of having run.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from chabagan.core.actions import ProposedAction
from chabagan.core.analysis import ScenarioBundle
from chabagan.core.model import TelemetrySet, Window
from chabagan.core.ports import ApplyResult, ObservationPending
from chabagan.core.release import IMAGE_FIELD, ReleaseService, image, telemetry_set

ACTOR = "chabagan-release"


class OwnDeployment:
    name = "own-deployment"

    def __init__(self, releases: ReleaseService, bundle: ScenarioBundle):
        self.releases, self.bundle = releases, bundle
        self.hold_seconds = releases.settings.verify_hold_seconds

    def apply(self, action: ProposedAction, dry_run: bool = False) -> ApplyResult:
        s = self.releases.settings
        if action.action != "roll_back":
            raise LookupError(f"{action.action} is not available for {s.service}: its releases are rolled "
                              f"back, not patched (no mesh object, no Git-managed manifest)")
        if action.field != IMAGE_FIELD or not str(action.to_value or "").startswith(f"{s.service}:"):
            raise LookupError(f"{action.target} {action.field} -> {action.to_value} is not an image of {s.service}")
        version = str(action.to_value).split(":", 1)[1]
        current = [dict(i) for i in self.releases.deployer.instances()]
        behind = [i for i in current if i["version"] != version]
        before = ", ".join(f"{i['name']}={image(s.service, i['version'])}" for i in current)
        if not behind:
            return ApplyResult(False, before, before, "already in the desired state; nothing changed",
                               simulated=False)
        after = ", ".join(f"{i['name']}={action.to_value}" for i in current)
        if dry_run:
            return ApplyResult(False, before, after, f"dry run: would move {', '.join(i['name'] for i in behind)} "
                               f"to {version}, one at a time", simulated=False)
        for inst in behind:  # rolling, like the release itself: one instance at a time, each ready first
            self.releases.deployer.set_version(inst["name"], version)
            self.releases.record_rollback(self.bundle.id, inst["name"], version, ACTOR)
        self.releases.record_rolled_back(self.bundle.id, ACTOR, action.idempotency_key)
        return ApplyResult(True, before, after, f"{', '.join(i['name'] for i in behind)} moved back to "
                           f"{version}, one at a time, each ready before the next (real processes)",
                           simulated=False)

    def observe(self, seconds: float) -> TelemetrySet:
        st = self.releases.state(self.bundle.id)
        done = next((e.timestamp for e in reversed(st.events) if e.event_type == "release_rolled_back"), None)
        if done is None:
            raise RuntimeError("the release has not been rolled back; there is nothing to verify")
        now: datetime = self.releases.clock.now()
        elapsed = (now - done).total_seconds()
        if elapsed < seconds:
            raise ObservationPending(f"hold not elapsed: {elapsed:.0f}s of {seconds:g}s since the rollback")
        sample = self.releases.telemetry.sample(done)
        requests = list(sample.get("requests") or [])
        need = self.releases.settings.min_requests
        if len(requests) < need:
            raise ObservationPending(f"only {len(requests)} requests since the rollback; {need} are needed "
                                     f"to judge")
        return telemetry_set(requests, Window(done, now), self.releases.settings, f"{self.bundle.id}-V")


class OwnDeploymentFactory:
    """RemediationFactory for release bundles. Nothing is replayed: the deployment itself is the state."""

    def __init__(self, releases: ReleaseService):
        self.releases = releases

    def __call__(self, bundle: ScenarioBundle, applied: list[Mapping[str, Any]]) -> OwnDeployment:
        return OwnDeployment(self.releases, bundle)
