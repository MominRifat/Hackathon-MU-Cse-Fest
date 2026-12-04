"""Simulated cluster (Remediation port). Every result it returns is labelled simulated.

There is no real mesh in this challenge (statement Section 13, explicit
non-targets), so remediation runs against a world model built only from the
scenario's own data. Nothing in it is keyed to a scenario id.

The world model:
- Live configuration = the latest change per (object, field) by effective time.
- Observed value rates: when a change takes effect inside the window and the
  user-visible error rate steps across it, the rate before belongs to the old
  value and the rate after to the new one (this is how scenario H shows that
  the prior revision is also broken: 20 -> ~14% errors, 0 -> 100%).
- Setting a field back to the value it held before its latest change, when that
  change is recent (inside the look-back) and the value was not observed
  failing, is assumed to restore health ("last known good", stated in the note).
- A limit set to zero or below admits nothing: 100% failure.
- Anything else is unknown, and the platform assumes no improvement.
- Quarantining a pod removes its failures only if every failing span and log
  came from pods that are now quarantined. A circuit breaker on a failing
  upstream does not fix the upstream. A fall-back off an excluded subset does
  not change the user-visible rate (that traffic was never counted).
- A self-healing GitOps controller that owns the object's repository path
  reverts any out-of-band write within revert_within_seconds; a change through
  the watched repository is synced instead (scenario G).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Mapping, Optional

from chabagan.core.actions import CATALOG, VIA_GIT, VIA_OUT_OF_BAND, ProposedAction
from chabagan.core.analysis import ScenarioBundle
from chabagan.core.evidence import ChangeEvent
from chabagan.core.indicator import compute_from_requests
from chabagan.core.model import RequestObservation, TelemetrySet, Window
from chabagan.core.ports import ApplyResult
from chabagan.core.safety import controllers_from_metrics, merge_controllers
from chabagan.core.slo import SLOConfig

STEP_THRESHOLD = 0.05  # a step in the error rate this large across a change is attributed to the value


@dataclass(frozen=True)
class SimSettings:
    healthy_error_rate: float = 0.0002  # assumption: a healthy service fails 0.02% of requests
    lookback_minutes: float = 60.0  # how recent a change must be for its previous value to count as known good


def _num(value: Optional[str]) -> Optional[float]:
    try:
        return float(value) if value is not None else None
    except ValueError:
        return None


class SimulatedCluster:
    name = "simulated-cluster"

    def __init__(self, bundle: ScenarioBundle, slo: SLOConfig, settings: SimSettings = SimSettings()):
        self.bundle = bundle
        self.slo = slo
        self.settings = settings
        tel = bundle.telemetry
        self.window = tel.window
        self.rps = len(tel.observations) / tel.window.seconds if tel.window.seconds else 0.0
        self.routes = sorted({o.route for o in tel.observations}) or ["/"]
        self.service = slo.service
        self.changes = sorted(bundle.evidence.changes, key=lambda c: c.effective_at)
        self.latest: dict[tuple[str, str], ChangeEvent] = {}
        for c in self.changes:
            self.latest[(c.object_ref, c.field)] = c
        self.live: dict[tuple[str, str], Optional[str]] = {k: c.current_value for k, c in self.latest.items()}
        self.initial_live = dict(self.live)
        self.git: dict[tuple[str, str], Optional[str]] = {
            k: next((c.current_value for c in reversed(self.changes)
                     if (c.object_ref, c.field) == k and c.source != "platform"), c.current_value)
            for k, c in self.latest.items()}
        self.value_rates: dict[tuple[str, str, Optional[str]], float] = {}
        self._learn_steps()
        self.baseline_rate = self._user_rate(tel.window.end - timedelta(seconds=60), tel.window.end)
        self.rate = self.baseline_rate
        self.quarantined: set[str] = set()
        self.out_of_band: set[tuple[str, str]] = set()
        self.notes: list[str] = []
        ctx = bundle.context
        self.controllers = merge_controllers(ctx.controllers, controllers_from_metrics(tel.metrics))

    # ------------------------------------------------------------------ learning from the window

    def _user_rate(self, start, end) -> float:
        obs = [o for o in self.bundle.telemetry.observations if start <= o.timestamp < end]
        if not obs:
            return 0.0
        res = compute_from_requests(obs, Window(start, end), self.slo)
        return res.user_error_rate or 0.0

    def _learn_steps(self) -> None:
        w = self.window
        for c in self.changes:
            eff = c.effective_at
            if not (w.start + timedelta(seconds=60) <= eff <= w.end - timedelta(seconds=60)):
                continue
            before, after = self._user_rate(w.start, eff), self._user_rate(eff, w.end)
            if abs(after - before) >= STEP_THRESHOLD:
                self.value_rates[(c.object_ref, c.field, c.previous_value)] = before
                self.value_rates[(c.object_ref, c.field, c.current_value)] = after

    def _rate_for(self, key: tuple[str, str], value: Optional[str]) -> tuple[float, str]:
        if (key[0], key[1], value) in self.value_rates:
            r = self.value_rates[(key[0], key[1], value)]
            return r, f"{key[1]}={value} was observed failing {r:.2%} of user requests in the window"
        if "subsets[" in key[1]:
            return self.rate, (f"{key[1]} only changes a subset whose traffic is excluded from the user-visible "
                               "indicator; the remaining user-visible failures are not affected")
        latest = self.latest.get(key)
        recent =latest is not None and latest.effective_at >= self.window.start - timedelta(
            minutes=self.settings.lookback_minutes)
        if latest is not None and recent and value == latest.previous_value:
            return (self.settings.healthy_error_rate,
                    f"{key[1]}={value} is the last known good value before {latest.change_ref} "
                    f"(assumed healthy: no failing telemetry was observed with it)")
        n = _num(value)
        if n is not None and n <= 0 and "connectionpool" in key[1].lower():
            return 1.0, f"{key[1]}={value} admits no connections"
        return self.rate, f"no evidence that {key[1]}={value} changes the failure; assumed unchanged"

    # ------------------------------------------------------------------ Remediation port

    def _owner(self, key: tuple[str, str]) -> Optional[Mapping[str, Any]]:
        change = self.latest.get(key)
        if change is None:
            return None
        for ctl in self.controllers:
            path = str(ctl.get("path") or "")
            if ctl.get("self_heal") and path and (change.repository or "").startswith(path):
                return ctl
        return None

    def apply(self, action: ProposedAction, dry_run: bool = False) -> ApplyResult:
        also = [{"field": c.field, "to_value": c.previous_value} for c in action.also_reverts]
        return self._apply(action.action, action.target, action.field, action.to_value, dry_run, also)

    def _apply(self, name: str, target: str, field: Optional[str], to_value: Optional[str],
               dry_run: bool = False, also: Optional[list[Mapping[str, Any]]] = None) -> ApplyResult:
        kind = CATALOG[name]
        if name in ("roll_back", "open_revert_pr"):
            key = (target, field or "")
            if key not in self.live:
                raise LookupError(f"{target} has no field {field} in the simulated cluster")
            before = self.live[key]
            if before == to_value:
                return ApplyResult(False, before, before, "already in the desired state; nothing changed")
            rate, why = self._rate_for(key, to_value)
            if dry_run:
                return ApplyResult(False, before, to_value, f"dry run: {why}")
            keys = [(key, to_value)] + [((target, a["field"]), a["to_value"]) for a in (also or [])
                                        if (target, a["field"]) in self.live]
            for k, v in keys:
                self.live[k] = v
                if kind.via == VIA_GIT:
                    self.git[k] = v
                    self.out_of_band.discard(k)
                else:
                    self.out_of_band.add(k)
            note = ("revert committed to the watched repository and synced by the controller (simulated)"
                    if kind.via == VIA_GIT else "written directly to the running cluster (simulated)")
            if len(keys) > 1:
                note += "; same commit also restored " + ", ".join(f"{k[1]}={v}" for k, v in keys[1:])
            self.rate = rate
            return ApplyResult(True, before, to_value, f"{note}; {why}")
        if name == "quarantine":
            pod = target.split("/", 1)[-1]
            if dry_run:
                return ApplyResult(False, "serving", "isolated", f"dry run: isolate {pod}")
            if pod in self.quarantined:
                return ApplyResult(False, "isolated", "isolated", "already isolated; nothing changed")
            self.quarantined.add(pod)
            failing = {s.pod for s in self.bundle.evidence.spans if s.is_error and s.pod} | \
                      {log.pod for log in self.bundle.evidence.logs if getattr(log, "pod", None)
                       and getattr(log, "level", "").lower() in ("error", "fatal")}
            if failing and failing <= self.quarantined:
                self.rate = self.settings.healthy_error_rate
                why = f"every failing span came from {', '.join(sorted(failing))}"
            else:
                why = "failures also come from pods that are still serving; no improvement assumed"
            return ApplyResult(True, "serving", "isolated", f"{pod} removed from endpoints (simulated); {why}")
        if name in ("circuit_break_single_route", "fall_back", "retry_with_backoff", "refresh"):
            if dry_run:
                return ApplyResult(False, None, to_value, f"dry run: {name} on {target}")
            note = {"circuit_break_single_route": "breaker opened; the upstream itself is still failing",
                    "fall_back": "subset traffic shifted to stable; that traffic was excluded from the "
                                 "user-visible indicator, so the indicator is unchanged"}.get(name, "applied")
            return ApplyResult(True, None, to_value, f"{note} (simulated)")
        if name == "escalate":
            return ApplyResult(False, None, None, "escalation changes nothing in the cluster")
        raise LookupError(f"the simulated cluster cannot perform {name}")

    def observe(self, seconds: float) -> TelemetrySet:
        notes = []
        for key in sorted(self.out_of_band):
            ctl = self._owner(key)
            if ctl and seconds >= float(ctl.get("revert_within_seconds") or 0):
                self.live[key] = self.git[key]
                self.rate, _ = self._rate_for(key, self.git[key])
                if (key[0], key[1], self.git[key]) not in self.value_rates and self.git[key] == \
                        self.latest[key].current_value:
                    self.rate = self.baseline_rate
                notes.append(f"{ctl.get('name')} self-heal reverted {key[0]} {key[1]} to {self.git[key]} "
                             f"within {ctl.get('revert_within_seconds')}s")
        self.out_of_band.clear()
        self.notes.extend(notes)
        start = self.window.end
        end = start + timedelta(seconds=seconds)
        n = int(round(self.rps * seconds))
        obs = []
        for i in range(n):
            failed = int((i + 1) * self.rate) > int(i * self.rate)
            obs.append(RequestObservation(
                id=f"SIM-{i:06d}", timestamp=start + timedelta(seconds=seconds * i / max(n, 1)),
                route=self.routes[i % len(self.routes)], service=self.service,
                outcome="error" if failed else "success", attempt_number=1, is_canary=False,
                mesh_rejected=False))
        return TelemetrySet(window=Window(start, end), observations=obs, metrics=[])


class SimulatedClusterFactory:
    """RemediationFactory: rebuilds the world and replays what the history says was applied."""

    def __init__(self, slo: SLOConfig, settings: SimSettings = SimSettings()):
        self.slo = slo
        self.settings = settings

    def __call__(self, bundle: ScenarioBundle, applied: list[Mapping[str, Any]]) -> SimulatedCluster:
        world = SimulatedCluster(bundle, self.slo, self.settings)
        for d in applied:
            if d.get("applied", True):
                world._apply(d["action"], d["target"], d.get("field"), d.get("to_value"),
                             also=d.get("also_reverts") or [])
        return world
