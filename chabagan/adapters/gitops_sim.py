"""Simulated GitOps controller (R11). Every result it returns is labelled simulated.

There is no real Argo CD or Flux in this challenge (statement Section 14), so the controller's
behaviour is modelled from the deployment facts in the scenario context, never from its id:

- Argo CD auto-sync picks up a merged revision within its reconciliation timeout (180 s by
  default; an assumption, stated), unless a deny sync window covers the application: then the
  sync waits for the end of the window. Self-heal is paused by the same window.
- A Flux-style Kustomization reconciles every `interval` from its last reconcile. A merged
  revision lands at the next tick; an out-of-band write is reverted at the next tick.
- The projected indicator: while the attributed fields hold their restored values the error ratio
  is the healthy assumption; otherwise it stays at the ratio measured over the incident's last hour.
"""
from __future__ import annotations

import math
from datetime import datetime, timedelta
from typing import Any, Mapping


class SimulatedGitOpsController:
    name = "simulated-gitops"

    def _next_tick(self, plan: Mapping[str, Any], after: datetime) -> datetime:
        c = plan["controller"]
        interval = float(c.get("interval_minutes") or 0)
        last = datetime.fromisoformat(c["last_reconcile"]) if c.get("last_reconcile") else None
        if not interval or last is None:
            return after
        k = max(0, math.ceil((after - last).total_seconds() / 60 / interval))
        tick = last + timedelta(minutes=k * interval)
        return tick if tick >= after else tick + timedelta(minutes=interval)

    def sync(self, plan: Mapping[str, Any], revision: str, merged_at: datetime) -> dict:
        c = plan["controller"]
        if c["kind"] == "flux":
            at = self._next_tick(plan, merged_at)
            return {"status": "synced", "revision": revision, "at": at.isoformat(), "simulated": True,
                    "reason": f"next {c.get('interval_minutes'):g}-min reconcile after the merge",
                    "method": "next reconcile tick from the last observed reconcile"}
        for w in plan.get("sync_windows", []):
            start, end = datetime.fromisoformat(w["start"]), datetime.fromisoformat(w["end"])
            if start <= merged_at < end:
                return {"status": "synced", "revision": revision, "at": end.isoformat(), "simulated": True,
                        "deferred_until": end.isoformat(),
                        "reason": f"deferred by the deny window until {end.strftime('%H:%M')}",
                        "method": "sync window end"}
        poll = float(c.get("interval_minutes") or 0)
        at = merged_at + timedelta(minutes=poll)
        return {"status": "synced", "revision": revision, "at": at.isoformat(), "simulated": True,
                "reason": f"auto-sync within {poll:g} min (assumed default)" if poll else "applied on merge",
                "method": "auto-sync poll"}

    def observe(self, plan: Mapping[str, Any], facts: Mapping[str, Any], start: datetime, minutes: int) -> dict:
        synced = datetime.fromisoformat(facts["synced_at"])
        bridge = datetime.fromisoformat(facts["bridge_at"]) if facts.get("bridge_at") else None
        ind = plan["indicator"]
        out = []
        for i in range(minutes):
            t = start + timedelta(minutes=i)
            restored = t >= synced or (bridge is not None and t >= bridge)
            out.append({"at": t.isoformat(), "restored": restored,
                        "bad_ratio": ind["healthy_bad_ratio"] if restored else ind["incident_bad_ratio"]})
        res: dict[str, Any] = {"minutes": out, "simulated": True, "regressions": [],
                               "method": "projected from the controller model and the incident's measured error ratio"}
        if plan["controller"]["kind"] == "flux":
            tick = self._next_tick(plan, start + timedelta(seconds=1))
            res["counterfactual_out_of_band"] = (
                f"an out-of-band fix at {start.strftime('%H:%M')} would be reverted at the {tick.strftime('%H:%M')} "
                f"reconcile ({(tick - start).total_seconds() / 60:g} min in): a hold shorter than that would have "
                f"passed it; this hold is {minutes} min")
        return res
