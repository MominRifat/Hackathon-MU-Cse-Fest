"""R12 Verify: "cause removed" and "symptom resolved" are recorded separately.

The cause is removed when a change restores the attributed field (a revert, or a direct patch)
and, for Git, the controller has synced it. The symptom is resolved only when the R8 evaluator
sees the indicator healthy for a hold period after that. When the cause is gone and the symptom
stays, the system is metastable (a retry storm keeps the upstream overloaded): the right next step
is a held load-shedding action for a human to approve - never another revert, which would loop.
A controller that re-applies the bad revision after a manual fix is a silent regression.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Optional

from chabagan.core.mechanism import Mechanism, error_table
from chabagan.core.slo72 import Evaluator, SliSpec, load_sli
from chabagan.core.telemetry import ChangeRec, QueryBudget, TelemetryPorts


def _removals(cause: ChangeRec, changes: list[ChangeRec]) -> tuple[list[dict], list[dict]]:
    """Changes after the cause that restore its previous value, and controller events that undo them."""
    previous = {f: p for f, p, _ in cause.fields}
    removals, regressions = [], []
    for c in changes:
        if c.at <= cause.at or c.object != cause.object:
            continue
        for f, _, v in c.fields:
            if f in previous and v == previous[f]:
                synced = [s for s in changes if s.source == "gitops" and s.revision and s.revision == c.revision
                          and s.at >= c.at and str(s.extra.get("result", "")).lower().startswith("succe")]
                removals.append({"id": c.id, "source": c.source, "at": c.at.isoformat(), "field": f, "value": v,
                                 "by": c.author, "synced": synced[0].at.isoformat() if synced else None,
                                 "effective": (synced[0].at if synced else c.at).isoformat()})
    for r in removals:
        for c in changes:
            if c.source == "gitops" and c.at > datetime.fromisoformat(r["at"]) and c.revision == cause.revision:
                regressions.append({"id": c.id, "at": c.at.isoformat(), "event": c.verb,
                                    "result": c.extra.get("result"), "undid": r["id"],
                                    "note": f"controller re-applied {cause.id} after the fix {r['id']}: "
                                            f"silent regression"})
    return removals, regressions


def assess(ports: TelemetryPorts, sli: SliSpec, attribution: dict, mechanisms: list[Mechanism], changes: list[ChangeRec],
           budget: QueryBudget, hold_minutes: int = 5) -> dict:
    primary = attribution.get("primary")
    out: dict[str, Any] = {"cause_removed": False, "symptom_resolved": None, "hold_minutes": hold_minutes}
    data = load_sli(sli, ports.metrics, budget)
    ev = Evaluator(data)
    grid = data.grid
    end = grid.points - 1
    if not primary:
        out["note"] = "no attributed change: cause removal cannot be judged"
        return out
    cause = next((c for c in changes if c.id == primary["id"]), None)
    if cause is None:
        out["note"] = f"change {primary['id']} is no longer in the change sources"
        return out
    removals, regressions = _removals(cause, changes)
    out["removals"], out["regressions"] = removals, regressions
    if not removals:
        w = ev.window(end, hold_minutes)
        out.update(symptom_resolved=bool(w["burn"] is not None and w["burn"] < 1), indicator=w,
                   note="the attributed change is still in place")
        return out
    eff = datetime.fromisoformat(removals[-1]["effective"])
    if regressions and datetime.fromisoformat(regressions[-1]["at"]) > eff:
        out["note"] = regressions[-1]["note"]
        out["cause_removed"] = False
    else:
        out["cause_removed"] = True
    start = grid.index(eff) + 1
    after = end - start + 1
    if after < hold_minutes:
        out.update(symptom_resolved=None, note=f"only {after} min since the cause was removed; the hold is "
                                                f"{hold_minutes} min - keep observing")
        return out
    w = ev.window(end, after)
    tail = ev.window(end, hold_minutes)
    resolved = bool(w["burn"] is not None and tail["burn"] is not None and tail["burn"] < 1)
    out.update(symptom_resolved=resolved, since=eff.isoformat(), indicator_since_removal=w,
               indicator_hold=tail)
    if out["cause_removed"] and not resolved:
        before = error_table(ports.metrics, max(0, start - after), start - 1, budget)
        later = error_table(ports.metrics, start, end, budget)
        top = lambda rows: next((f"{r.code} {r.flags} at reporter={r.reporter}" for r in rows  # noqa: E731
                                 if r.count >= 20), "none")  # rows come sorted by count
        shifted = top(before) != top(later)
        out["verdict"] = "cause removed, symptom persists"
        out["metastable"] = {
            "detected": True,
            "before_removal": top(before), "after_removal": top(later), "error_mix_changed": shifted,
            "explanation": ("the trigger is gone but the failure sustains itself: callers' retries keep "
                            f"{(mechanisms[0].destination if mechanisms else 'the upstream')} overloaded "
                            f"(errors now {top(later)}, previously {top(before)})"),
        }
        out["next_step"] = {
            "action": "shed_load", "target": f"route traffic to {(mechanisms[0].destination if mechanisms else '')}",
            "detail": "temporarily shed a share of caller traffic / cut the retry budget so the upstream can drain",
            "autonomy": "L2", "held": True, "reason": "load shedding drops user requests: needs a named human's "
                                                       "approval of the exact share and duration",
            "not": "no further revert: the cause is already removed, a second revert would be a loop"}
    elif out["cause_removed"]:
        out["verdict"] = "cause removed, symptom resolved"
    else:
        out["verdict"] = "cause re-applied by the controller (silent regression)"
    return out
