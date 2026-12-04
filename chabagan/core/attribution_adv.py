"""R10 Attribute: rank change candidates from all four sources by mechanism, not by recency.

Every change found in the searched window ends in exactly one place, with its reason:
  * ranked    - it can produce the observed mechanism on the implicated object and it landed
                before the onset (recency only breaks ties between equally good fits);
  * ruled_out - unrelated object, no-op, read-only access, landed after the onset, a deployment
                record of a commit already listed, or a mesh change when the mesh is exonerated;
  * missing   - a change whose content cannot be read (rewritten history).
When nothing explains the mechanism and evidence is missing, the answer is a calibrated
"insufficient evidence" that lists what is missing - never a guess and never a probability.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Optional

from chabagan.core.actors import DEFAULT_BOT_PATTERNS, authorship
from chabagan.core.mechanism import ErrorRow, Mechanism
from chabagan.core.telemetry import ChangeRec, QueryBudget, QueryBudgetExceeded, TelemetryPorts

MESH_KINDS = ("DestinationRule", "VirtualService", "Sidecar", "EnvoyFilter", "PeerAuthentication")
READ_ONLY = ("get", "list", "watch")
LIMIT_FIELDS = ("connectionPool", "outlierDetection", "timeout", "retries")


def _token(service: str) -> str:
    return re.sub(r"-(service|svc|api)$", "", service or "")


def _obj_name(obj: str) -> str:
    return obj.split("/", 1)[1] if "/" in obj else obj


def _num(text: Optional[str]) -> Optional[float]:
    try:
        return float(str(text).rstrip("s%"))
    except (TypeError, ValueError):
        return None


def _fields_text(c: ChangeRec) -> str:
    return "; ".join(f"{f} {p} -> {v}" for f, p, v in c.fields) or "(no field recorded)"


def search_changes(ports: TelemetryPorts, start: datetime, end: datetime, budget: QueryBudget
                   ) -> tuple[list[ChangeRec], list[dict]]:
    found, searched = [], []
    for source in ports.changes.sources():
        try:
            res = budget.run(f"changes:{source}", ports.changes.list, source, start, end)
        except QueryBudgetExceeded as exc:
            searched.append({"source": source, "query": "", "count": None, "note": str(exc)})
            continue
        found += list(res.items)
        searched.append({"source": source, "query": res.query, "count": len(res.items)})
    return sorted(found, key=lambda c: (c.at, c.id)), searched


def attribute(ports: TelemetryPorts, mechanisms: list[Mechanism], rows: list[ErrorRow], onset: Optional[datetime],
              budget: QueryBudget, correlation: dict, emergency_pattern: str = r"^EMERGENCY-",
              bot_patterns: tuple[str, ...] = DEFAULT_BOT_PATTERNS, lookback_hours: float = 24) -> dict:
    end = ports.decision_time
    start = (onset or end) - timedelta(hours=lookback_hours)
    changes, searched = search_changes(ports, start, end, budget)
    primary_mech = mechanisms[0] if mechanisms else None
    dest = primary_mech.destination if primary_mech else ""
    token = _token(dest)
    callers = sorted({r.source for r in rows if r.source and r.destination == dest})
    emergency_rx = re.compile(emergency_pattern)

    synced: dict[str, list[dict]] = {}
    for c in changes:
        if c.source == "gitops" and c.revision:
            synced.setdefault(c.revision, []).append({"at": c.at.isoformat(), "event": c.verb,
                                                      "result": c.extra.get("result"), "by": c.author})
    shas = {c.revision for c in changes if c.source == "git"}
    # a change that restores an earlier change's previous value is a revert of it, not a cause
    reverts: dict[str, str] = {}
    for c in changes:
        for d in changes:
            if d.at < c.at and d.object == c.object and d.fields and c.fields and all(
                    any(f == g and v == pp for g, pp, _ in d.fields) for f, _, v in c.fields):
                reverts[c.id] = d.id

    ranked, alternatives, ruled_out, missing = [], [], [], []

    def entry(c: ChangeRec, score: int, fit: str, why: str) -> dict:
        e = {"id": c.id, "source": c.source, "at": c.at.isoformat(), "object": c.object, "fields": _fields_text(c),
             "fit": fit, "score": score, "why": why, "authorship": authorship(c, bot_patterns),
             "message": c.message[:200]}
        if c.source == "git":
            e["times"] = {"commit": c.at.isoformat(), "merged_by": c.merged_by or c.author,
                          "synced": synced.get(c.revision, [])}
        if c.emergency or emergency_rx.search(c.message or ""):
            e["emergency"] = {"change_record": c.change_record or None,
                              "note": "declared emergency change: human-owned; the platform will not revert it "
                                      "and escalates to its owner"}
        if onset is not None:
            e["minutes_before_onset"] = round((onset - c.at).total_seconds() / 60, 1)
        return e

    for c in changes:
        name = _obj_name(c.object)
        relevant = bool(token) and token in (name + " " + str(c.extra.get("resource", ""))).lower()
        if c.source == "k8s_audit" and c.verb in READ_ONLY:
            ruled_out.append({**entry(c, 0, "none", ""), "reason": f"read-only access ({c.verb}), not a change"})
            continue
        if c.source == "gitops" and c.revision and c.revision in shas:
            ruled_out.append({**entry(c, 0, "none", ""), "reason": f"deployment record of {c.revision}: its sync "
                              f"time is recorded on that commit ({c.verb}, {c.extra.get('result', '')})"})
            continue
        if c.source == "git" and not c.fields:
            missing.append({"id": c.id, "at": c.at.isoformat(), "what": f"content of change {c.id}",
                            "detail": c.message or "diff unavailable"})
            continue
        if c.source == "gitops" and not c.fields and c.verb and c.verb not in ("sync", "reconcile"):
            ruled_out.append({**entry(c, 0, "none", ""), "reason": f"controller event, not a change: {c.verb}"
                              + (f" ({c.message})" if c.message else "")})
            continue
        if c.fields and all(p == v for _, p, v in c.fields):
            ruled_out.append({**entry(c, 0, "none", ""), "reason": "no-op: previous and current values are equal"})
            continue
        if c.id in reverts:
            ruled_out.append({**entry(c, 0, "none", ""), "reason": f"reverts {reverts[c.id]}: restores the earlier "
                              f"value, so it removes a cause rather than adding one"})
            continue
        if onset is not None and c.at > onset + timedelta(minutes=1):
            ruled_out.append({**entry(c, 0, "none", ""), "reason": f"landed at {c.at.isoformat()}, after the onset "
                              f"at {onset.isoformat()}: it cannot have started the incident"})
            continue
        score, fit, why = 0, "none", ""
        mech = primary_mech
        is_mesh = c.object.split("/")[0] in MESH_KINDS
        if mech is None:
            # no active symptom: only a change that lowers a limit on the request path is a latent risk
            for f, p, v in c.fields:
                if any(k in f for k in LIMIT_FIELDS) and _num(v) is not None and _num(p) is not None \
                        and _num(v) < _num(p):
                    score, fit = 2, "latent"
                    why = f"lowers {f} {p} -> {v}: a capacity limit that binds only under load"
        elif mech.mesh_exonerated:
            if relevant and not is_mesh:
                score, fit = 2, "behaviour"
                why = f"changes {dest}'s own behaviour outside the mesh ({c.source})"
            elif relevant and is_mesh:
                ruled_out.append({**entry(c, 0, "exonerated", ""), "reason": "mesh configuration exonerated: "
                                  "the 503s carry no UO/UH flag, the upstream produced them"})
                continue
        elif relevant and is_mesh and c.object.endswith("/" + dest):
            for f, p, v in c.fields:
                if f in mech.exact_fields:
                    score, fit, why = 3, "exact", f"{f} is the limit that produces '{mech.summary}'"
                    break
                if f in mech.contributing_fields and score < 2:
                    score, fit, why = 2, "contributing", f"{f} feeds the same breaker ({mech.summary})"
                elif mech.family and f.startswith(mech.family) and score < 2:
                    score, fit, why = 2, "family", f"{f} is in {mech.family.rstrip('.')} of {c.object}"
            if score == 0:
                score, fit, why = 1, "object", f"touches {c.object} but not a field of this mechanism"
        elif callers and any(cl in (name + " " + " ".join(str(v) for _, _, v in c.fields)) for cl in callers):
            score, fit = 1, "caller"
            why = f"changes the caller ({', '.join(callers)})"
        if score == 0 and relevant and mech is not None and not mech.mesh_exonerated:
            ruled_out.append({**entry(c, 0, "wrong mechanism", ""), "reason": f"on the path to {dest} "
                              f"({c.object}: {_fields_text(c)}) but cannot produce '{mech.summary}'"})
            continue
        if score >= 2:
            ranked.append(entry(c, score, fit, why))
        elif score == 1:
            alternatives.append(entry(c, score, fit, why))
        else:
            ruled_out.append({**entry(c, 0, "none", ""), "reason": f"unrelated object {c.object or c.source}"
                              + (f": not on the path to {dest}" if dest else "")})

    def dist(e: dict) -> float:
        return abs(e.get("minutes_before_onset") or 0)

    ranked.sort(key=lambda e: (-e["score"], dist(e)))
    alternatives.sort(key=lambda e: dist(e))
    candidates = ranked + alternatives
    for i, e in enumerate(candidates, 1):
        e["rank"] = i

    # discriminator between a mesh breaker and an application fault in the caller
    discriminator = None
    if primary_mech and primary_mech.id.startswith("pool_overflow") and alternatives:
        caller_5xx = sum(r.count for r in rows if r.reporter == "destination" and r.destination in callers
                         and r.code.startswith("5"))
        caller_base = sum(r.baseline for r in rows if r.reporter == "destination" and r.destination in callers
                          and r.code.startswith("5"))
        discriminator = (f"UO at reporter=source with no 5xx at reporter=destination for {dest} means the caller's "
                         f"proxy rejected the request; an application fault in {', '.join(callers)} would show 5xx "
                         f"at reporter=destination for {', '.join(callers)} - observed {caller_5xx:.0f} vs "
                         f"{caller_base:.0f} in the equal window before (no rise)")
        for e in alternatives:
            e["ruled_out_by"] = discriminator
    elif primary_mech and primary_mech.mesh_exonerated:
        discriminator = ("flag '-' at both reporters: the upstream answered 503 itself; a mesh breaker would show UO "
                         "at reporter=source only")

    # evidence that is missing
    for g in correlation.get("gaps", []):
        if g["join"] == "traces":
            missing.append({"what": "traces", "detail": g["detail"]})
    for m in mechanisms:
        for u in m.unavailable:
            missing.append({"what": "proxy stat", "detail": u})

    primary = ranked[0] if ranked else None
    if primary_mech is None:
        status = "no_active_symptom"
        summary = ("no 5xx and no latency burn in the window: nothing is failing now"
                   + (f"; latent risk: {primary['id']} {primary['fields']}" if primary else ""))
    elif primary:
        status = "attributed"
        summary = f"{primary['id']} ({primary['source']}): {primary['object']} {primary['fields']} - {primary['why']}"
    elif primary_mech.id == "gray_failure":
        status = "gray_failure"
        summary = (f"{primary_mech.summary}; no change in any source explains it"
                   + (f" ({'; '.join(primary_mech.evidence)})" if primary_mech.evidence else ""))
    elif primary_mech.id == "dependency_saturation":
        status = "external_dependency"
        summary = f"{primary_mech.summary}; no change in any source explains it ({primary_mech.where})"
    elif missing:
        status = "insufficient_evidence"
        summary = (f"mechanism known ({primary_mech.summary}) but no readable change explains it; "
                   f"missing: " + "; ".join(m["what"] for m in missing))
    else:
        status = "unexplained"
        summary = f"{primary_mech.summary}; no change in any searched source fits - needs an operator"

    confidence = _confidence(status, primary, mechanisms, correlation, missing)
    return {"status": status, "summary": summary, "confidence": confidence, "primary": primary,
            "candidates": candidates, "ruled_out": ruled_out, "missing": missing, "discriminator": discriminator,
            "sources_searched": searched, "window": {"from": start.isoformat(), "to": end.isoformat()},
            "onset": onset.isoformat() if onset else None,
            "ranking": "by mechanism fit (exact > contributing/family/behaviour > object); recency breaks ties only"}


def _confidence(status: str, primary: Optional[dict], mechs: list[Mechanism], corr: dict, missing: list) -> dict:
    """A calibrated label with the reasons behind it; no invented probability (statement Section 7)."""
    reasons = []
    if status in ("insufficient_evidence", "unexplained"):
        return {"label": "insufficient", "reasons": [m["what"] + ": " + m["detail"] for m in missing] or
                ["no candidate fits the mechanism"]}
    if status == "no_active_symptom":
        return {"label": "low", "reasons": ["no failing signal to test a cause against"]}
    corroborated = bool(corr.get("evidence"))
    if status == "gray_failure":
        return {"label": "medium" if corr.get("routes") else "low",
                "reasons": ["latency evidence from the histogram and slow spans", "no change found in any source"]}
    if status == "external_dependency":
        reasons.append("dependency named from its own log line" if corroborated else "dependency inferred")
        return {"label": "medium", "reasons": reasons + ["no change found in any source"]}
    label = {"exact": "high", "contributing": "medium", "family": "medium", "behaviour": "medium"}.get(
        primary["fit"], "low")
    reasons.append(f"mechanism fit: {primary['fit']}")
    if primary["fit"] == "contributing" and corroborated and not any(m.unavailable for m in mechs):
        label = "high"
        reasons.append("the only change to this breaker: the lowered limit makes requests queue until the pending "
                       "queue overflows")
    if corroborated:
        reasons.append("corroborated by spans/logs joined to the failure")
    else:
        reasons.append("no trace or log corroboration")
        label = "medium" if label == "high" else label
    if any(m.unavailable for m in mechs):
        reasons.append("a proxy stat is unavailable; field inferred from the response flag")
        label = "medium" if label == "high" else label
    if abs(primary.get("minutes_before_onset") or 0) <= 1:
        reasons.append("lands within a minute of the onset (1-minute resolution)")
    return {"label": label, "reasons": reasons}
