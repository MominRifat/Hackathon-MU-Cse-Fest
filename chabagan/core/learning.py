"""R14: learn from operators - calibration, post-incident reviews, and reused corrections.

Ground truth for calibration is withheld (statement Section 21), so the platform does not grade
itself against an answer key it does not have. It measures what it can stand behind:
- attribution precision: of the attributions an operator reviewed, the share confirmed rather
  than corrected (Part I confirmations and Part II feedback), overall and per confidence label;
- correct-abstention rate: of the times the platform abstained (insufficient evidence, external
  dependency, gray failure, no active symptom, needs review), the share an operator agreed with;
- evidence-path validity: for each analysis, whether the path change -> field -> mechanism ->
  evidence -> query holds (the primary's field is one the mechanism names, the mechanism has
  evidence, every evidence item carries a query and a link that opens it).
Small samples are reported as counts with the sample size; no rate is turned into a probability.

Corrections are reused, visibly:
- An attribution correction (operator: "the cause was X, not Y") is stored with the signature of
  the analysis (mechanisms, the platform's primary, the chosen change's source/fit/object). A
  later analysis with the same mechanism whose candidates include a change with the chosen
  features ranks that one first, says which correction did it, and caps confidence at medium.
- A plan edit (Part I, R15) is a correction too: a later plan for the same action, target and
  field proposes the operator's value, names the correction, and still goes through the safety
  chain and approval like any other value.
"""
from __future__ import annotations

import copy
from typing import Any, Iterable, Mapping, Optional

from chabagan.core.errors import Forbidden, InvalidInput
from chabagan.core.ports import AuditStore, Clock, NewEvent

LEARN_STREAM = "META-LEARN"
VERDICTS = ("confirm", "correct", "abstain_right", "abstain_wrong")
ABSTAIN = ("insufficient_evidence", "external_dependency", "gray_failure", "no_active_symptom", "unexplained")


def _features(c: Mapping[str, Any]) -> dict:
    return {"source": c.get("source"), "fit": c.get("fit"), "object": c.get("object"),
            "fields": sorted(p.rsplit(" ", 3)[0] for p in str(c.get("fields", "")).split("; ") if p)}


def signature(att: Mapping[str, Any]) -> dict:
    p = att.get("primary") or {}
    return {"status": att.get("status"), "mechanisms": sorted(m["id"] for m in att.get("mechanisms", [])),
            "primary": _features(p) | {"id": p.get("id")} if p else None}


# ---------------------------------------------------------------- feedback (Part II attributions)


def record_feedback(store: AuditStore, clock: Clock, scenario: str, analysis: Mapping[str, Any], actor: str,
                    role: str, verdict: str, change_id: Optional[str], reason: str,
                    human_roles: tuple[str, ...]) -> dict:
    if verdict not in VERDICTS:
        raise InvalidInput(f"verdict {verdict!r} is not recognised", detail=f"use one of {', '.join(VERDICTS)}")
    if not actor or not reason:
        raise InvalidInput("actor and reason are required", detail="a correction names its author and its reason")
    if role not in human_roles:
        raise Forbidden(f"role {role!r} cannot record a correction", detail=f"reviewer roles: {', '.join(human_roles)}")
    att = analysis.get("attribute") or {}
    chosen = None
    if verdict == "correct":
        chosen = next((c for c in att.get("candidates", []) + att.get("ruled_out", []) if c.get("id") == change_id),
                      None)
        if chosen is None:
            raise InvalidInput(f"{change_id!r} is not a change this analysis found",
                               detail="name a candidate or ruled-out change id")
    n = sum(1 for e in store.load(LEARN_STREAM) if e.event_type == "attribution_feedback") + 1
    data = {"correction_id": f"COR-{n:03d}", "scenario": scenario, "verdict": verdict, "signature": signature(att),
            "chosen": (_features(chosen) | {"id": chosen.get("id")}) if chosen else None,
            "confidence": (att.get("confidence") or {}).get("label"), "reason": reason}
    store.append(LEARN_STREAM, [NewEvent("attribution_feedback", actor, role, reason, data)], clock.now(), None)
    return data | {"actor": actor, "role": role}


def load_feedback(store: AuditStore) -> list[dict]:
    return [dict(e.data) | {"actor": e.actor, "role": e.role, "at": e.timestamp.isoformat()}
            for e in store.load(LEARN_STREAM) if e.event_type == "attribution_feedback"]


def rerank(att: Mapping[str, Any], feedback: Iterable[Mapping[str, Any]]) -> dict:
    """Apply earlier corrections to a new attribution. Returns a copy; `learned` says what changed and why."""
    out = copy.deepcopy(dict(att))
    if out.get("status") != "attributed":
        return out
    mechs = {m["id"] for m in out.get("mechanisms", [])}
    for fb in reversed(list(feedback)):  # the most recent correction wins
        if fb.get("verdict") != "correct" or not fb.get("chosen"):
            continue
        if not mechs & set(fb["signature"].get("mechanisms", [])):
            continue
        want = fb["chosen"]
        match = next((c for c in out.get("candidates", []) if _features(c)["source"] == want["source"]
                      and _features(c)["fit"] == want["fit"] and _features(c)["object"] == want["object"]
                      and _features(c)["fields"] == want["fields"]), None)
        if not match or match.get("rank") == 1:
            continue
        before = out["primary"]["id"]
        rest = [c for c in out["candidates"] if c is not match]
        out["candidates"] = [match] + rest
        for i, c in enumerate(out["candidates"], 1):
            c["rank"] = i
        out["primary"] = match
        out["confidence"] = {"label": "medium", "reasons": [
            f"ranking changed by {fb['correction_id']} ({fb['actor']}, {fb['scenario']}): {fb['reason']}",
            f"the platform's own ranking put {before} first"]}
        out["summary"] = f"{match['id']} ({match['source']}): {match['object']} {match['fields']} - ranked first by " \
                         f"operator correction {fb['correction_id']}"
        out["learned"] = {"correction_id": fb["correction_id"], "by": fb["actor"], "from_scenario": fb["scenario"],
                          "reason": fb["reason"], "was_primary": before, "now_primary": match["id"]}
        break
    return out


# ---------------------------------------------------------------- plan corrections (Part I)


def plan_corrections(store: AuditStore, incident_ids: Iterable[str]) -> list[dict]:
    out = []
    for iid in incident_ids:
        for e in store.load(iid):
            if e.event_type == "plan_edited":
                orig = (e.data.get("step") or {}).get("edited_from") or {}
                out.append({"incident": iid, "actor": e.actor, "role": e.role, "reason": e.note,
                            "at": e.timestamp.isoformat(), "action": orig.get("action"), "target": orig.get("target"),
                            "field": orig.get("field"), "from_value": orig.get("to_value"),
                            "to_value": e.data.get("to_value")})
    return out


def matching_plan_correction(corrections: list[dict], action: str, target: str, field: Optional[str],
                             to_value: Optional[str], exclude_incident: str) -> Optional[dict]:
    hits = [c for c in corrections if c["incident"] != exclude_incident and c["action"] == action
            and c["target"] == target and c["field"] == field and str(c["from_value"]) == str(to_value)]
    return hits[-1] if hits else None


# ---------------------------------------------------------------- calibration


def evidence_path(analysis: Mapping[str, Any]) -> dict:
    att = analysis.get("attribute") or {}
    checks = []
    p = att.get("primary")
    mechs = att.get("mechanisms", [])
    if p:
        fields = _features(p)["fields"]
        named = {f for m in mechs for f in m.get("exact_fields", []) + m.get("contributing_fields", [])}
        fam = [m.get("family") for m in mechs if m.get("family")]
        ok = any(f in named or any(f.startswith(x) for x in fam) for f in fields) or p.get("source") != "git"
        checks.append({"check": "primary field is one the mechanism names", "ok": bool(ok or not fields)})
    for m in mechs:
        checks.append({"check": f"mechanism {m['id']} has evidence", "ok": bool(m.get("evidence"))})
    ev = (analysis.get("correlate") or {}).get("evidence", [])
    ids = [e.get("id") for e in ev]
    checks.append({"check": "evidence ids are unique", "ok": len(ids) == len(set(ids))})
    for e in ev:
        checks.append({"check": f"{e.get('id')} carries a query and a link", "ok": bool(e.get("query") and
                                                                                     e.get("link"))})
    good = sum(c["ok"] for c in checks)
    return {"valid": good == len(checks), "checks": len(checks), "passed": good,
            "failed": [c["check"] for c in checks if not c["ok"]]}


def calibration(feedback: list[dict], analyses: Mapping[str, Mapping[str, Any]], part1: list[dict]) -> dict:
    reviewed = [f for f in feedback if f["verdict"] in ("confirm", "correct")]
    abst = [f for f in feedback if f["verdict"] in ("abstain_right", "abstain_wrong")]
    p1_conf = [x for x in part1 if x["outcome"] in ("confirmed", "corrected")]
    by_label: dict[str, dict] = {}
    for f in reviewed:
        row = by_label.setdefault(f.get("confidence") or "none", {"confirmed": 0, "corrected": 0})
        row["confirmed" if f["verdict"] == "confirm" else "corrected"] += 1

    def rate(num: int, den: int) -> dict:
        return {"value": round(num / den, 3) if den else None, "n": den,
                "note": "no reviews yet" if not den else ("small sample: read as counts" if den < 10 else "")}

    confirmed = sum(f["verdict"] == "confirm" for f in reviewed) + sum(x["outcome"] == "confirmed" for x in p1_conf)
    paths = {sid: evidence_path(a) for sid, a in analyses.items()}
    platform_abst = {sid: a["attribute"]["status"] for sid, a in analyses.items()
                     if (a.get("attribute") or {}).get("status") in ABSTAIN}
    return {
        "attribution_precision": rate(confirmed, len(reviewed) + len(p1_conf)) | {
            "confirmed": confirmed, "corrected": len(reviewed) + len(p1_conf) - confirmed, "by_confidence": by_label},
        "correct_abstention_rate": rate(sum(f["verdict"] == "abstain_right" for f in abst), len(abst)) | {
            "platform_abstained_on": platform_abst},
        "evidence_path_validity": rate(sum(p["valid"] for p in paths.values()), len(paths)) | {"per_analysis": paths},
        "ground_truth": "withheld by the organisers; these rates are against operator reviews, not an answer key",
    }


# ---------------------------------------------------------------- post-incident review


def _line(t: str, who: str, what: str) -> str:
    return f"| {t} | {who} | {what.replace('|', '/')} |"


def _reading_lines(view: Mapping[str, Any]) -> list[str]:
    r = view.get("reading") or {}
    rd = r.get("reading")
    if not rd:
        return []
    out = [f"## Narrative (written by {r.get('model')}, checked by the output guardrail; not a decision)", "",
           rd["narrative"], "",
           f"- Change read as: {rd['intent']} - {rd.get('intent_reason') or 'no reason given'}",
           f"- Failing caller: {rd.get('failing_service')}; constrained callee: {rd.get('constrained_service')}"]
    out += [f"- Still unknown: {u}" for u in rd.get("unknowns", [])]
    out += [f"- Disagreement sent to a reviewer: {d}" for d in r.get("disagreements", [])]
    return out + [""]


def pir_incident(view: Mapping[str, Any]) -> str:
    a = view.get("attribution") or {}
    lines = [f"# Post-incident review: {view['id']} (scenario {view.get('scenario')})", "",
             "_Drafted by the platform from the event history; a human owns the final text._", "",
             "## Summary", f"- Status: **{view.get('status')}**, severity {view.get('severity')} "
             f"({view.get('severity_reason')})",
             f"- Cause: {a.get('summary', 'not attributed')}",
             f"- Attribution confirmed by a human: {view.get('attribution_confirmed')}",
             f"- Error budget consumed: {view.get('budget_consumed')}", "", *_reading_lines(view),
             "## Timeline", "",
             "| time | actor (role) | event |", "|---|---|---|"]
    for h in view.get("history", []):
        lines.append(_line(h["at"][:19].replace("T", " "), f"{h['actor']} ({h['role']})",
                           f"{h['type']}: {h.get('note', '')[:160]}"))
    lines += ["", "## Actions"]
    for x in view.get("executed", []) or []:
        lines.append(f"- {x.get('action')} {x.get('target')} {x.get('field') or ''}: {x.get('before')} -> "
                     f"{x.get('after')} (key {x.get('idempotency_key')}; approved by "
                     f"{', '.join(x.get('approved_by') or []) or 'guardrails'}; simulated={x.get('simulated')})")
    v = view.get("verification")
    lines += ["", "## Verification", f"- {v}" if v else "- not verified", "", "## Follow-ups"]
    lines += [f"- escalation: {e}" for e in view.get("escalations", [])] or ["- none recorded"]
    lines += ["", "## Evidence labels", "- measured: fixture telemetry; simulated: remediation results "
              "(simulated cluster); no figure here is a probability."]
    return "\n".join(lines)


def pir_advanced(analysis: Mapping[str, Any], saga: Optional[Mapping[str, Any]], alerts: list[dict]) -> str:
    att, dec, ver = analysis.get("attribute") or {}, analysis.get("decide") or {}, analysis.get("verify") or {}
    lines = [f"# Post-incident review: {analysis['scenario']} - {analysis.get('title')}", "",
             "_Drafted by the platform from the analysis, the R11 saga and the alert history._", "",
             "## Summary",
             f"- Attribution ({att.get('status')}, confidence {(att.get('confidence') or {}).get('label')}"
             f"): {att.get('summary')}", f"- Decision: {dec.get('recommendation')}"]
    if att.get("learned"):
        lines.append(f"- Ranking changed by correction {att['learned']['correction_id']} ({att['learned']['by']}): "
                     f"{att['learned']['reason']}")
    lines += ["", "## Detection (R8)"] + [f"- {f}" for f in (analysis.get("observe") or {}).get("findings", [])[:8]]
    lines += ["", "## Mechanism (R10)"] + [f"- {m['summary']} ({m['where']})" for m in att.get("mechanisms", [])]
    lines += ["", "## Ruled out"] + [f"- {r['id']} ({r['source']}): {r['reason']}" for r in att.get("ruled_out", [])]
    if att.get("missing"):
        lines += ["", "## Missing evidence"] + [f"- {m['what']}: {m['detail']}" for m in att["missing"]]
    if saga:
        lines += ["", f"## Remediation saga {saga['saga_id']} ({saga['status']})", "",
                  "| step | status | result |", "|---|---|---|"]
        for s in saga["steps"]:
            r = s.get("result") or {}
            lines.append(_line(s["step"], s["status"], str(r.get("summary") or r.get("verdict") or "")[:160]))
        lines += [f"- prediction: {p}" for p in saga["plan"].get("predictions", [])]
    lines += ["", "## Verification (R12)", f"- {ver.get('verdict') or ver.get('note') or 'n/a'}"]
    if alerts:
        lines += ["", "## Alerts (R13)"]
        for a in alerts:
            for h in a["history"]:
                lines.append(f"- {a['alert']} [{a['scope']}] {h['event']} at {h['at']} ({h['label']}): {h['note']}")
    lines += ["", "## Evidence labels", "- measured: fixture telemetry; simulated: controller sync and the projected "
              "indicator after the fix; no figure here is a probability."]
    return "\n".join(lines)
