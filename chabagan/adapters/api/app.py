"""HTTP adapter (statement Section 11 suggested endpoints).

Thin by design: it parses requests, calls the IncidentService and maps typed
domain errors to HTTP. Every error body has the Section 12 shape
{"error", "message", "detail"} (plus "state" when a record was left as it was).

Identity: the demo passes actor and role in the request body. A real
deployment would take them from an identity provider; the service already
refuses the agent identity for human decisions.

    uvicorn chabagan.adapters.api.app:app --port 8000
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from chabagan.bootstrap import Platform, build
from chabagan.core.errors import DomainError, InvalidInput, NotFound
from chabagan.core.pipeline import run as run_pipeline
from chabagan.core.slo72 import evaluate_all, openslo, prometheus_rules

STATIC = Path(__file__).parent / "static"


class Actor(BaseModel):
    actor: str = Field(min_length=1, description="who is acting")
    role: str = Field(min_length=1, description="their role, e.g. sre-oncall")


class OpenIncident(BaseModel):
    scenario: str = Field(min_length=1)
    actor: Optional[str] = None


class AttributionDecision(Actor):
    decision: Literal["confirm", "correct"] = "confirm"
    change_event: Optional[str] = None
    object_kind: Optional[str] = None
    object_name: Optional[str] = None
    field: Optional[str] = None
    previous_value: Optional[str] = None
    current_value: Optional[str] = None
    workload: Optional[str] = None
    kind: Optional[str] = None
    ruled_out: list[str] = []
    note: str = ""


class SeverityChange(Actor):
    severity: str
    reason: str = Field(min_length=1)


class PlanRequest(BaseModel):
    actor: Optional[str] = None
    role: str = "platform"


class ApprovalDecision(Actor):
    idempotency_key: str = Field(min_length=1)
    decision: Literal["approve", "reject", "escalate"] = "approve"
    note: str = ""


class ActionRequest(BaseModel):
    idempotency_key: str = Field(min_length=1)
    actor: str = Field(min_length=1)
    role: str = "platform"
    dry_run: bool = False
    # accepted for compatibility with the worked examples; the plan step is found by its key
    plan_id: Optional[str] = None
    action_id: Optional[str] = None
    action: Optional[str] = None
    target: Optional[str] = None


class VerificationRequest(BaseModel):
    actor: Optional[str] = None
    role: str = "platform"


class Closure(Actor):
    note: str = ""


class Resume(Actor):
    note: str = ""


class Reopen(Actor):
    reason: str = Field(min_length=1)


class KillSwitch(Actor):
    on: bool
    reason: str = Field(min_length=1)


class AutonomyChange(Actor):
    action: str = Field(min_length=1)
    level: Literal["L0", "L1", "L2", "L3"]
    reason: str = Field(min_length=1)


class AgentRun(BaseModel):
    reasoner: Optional[Literal["rules", "llm", "fault"]] = None


class PortSwap(BaseModel):
    port: Literal["metrics", "logs", "traces", "changes"]
    adapter: str = Field(min_length=1)


class PlanEdit(Actor):
    idempotency_key: str = Field(min_length=1)
    to_value: str = Field(min_length=1)
    reason: str = Field(min_length=1)


def create_app(platform: Optional[Platform] = None) -> FastAPI:
    app = FastAPI(title="CHA-BAGAN OPS AI", version="0.4.0",
                  description="Observe -> attribute -> decide -> remediate -> verify, with a human at every "
                              "irreversible step.")
    app.state.platform = platform

    def plat() -> Platform:
        if app.state.platform is None:
            app.state.platform = build()
        return app.state.platform

    @app.exception_handler(DomainError)
    async def domain_error(_: Request, exc: DomainError):
        return JSONResponse(status_code=exc.http_status, content=exc.body())

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError):
        first = exc.errors()[0] if exc.errors() else {}
        where = ".".join(str(p) for p in first.get("loc", []) if p != "body")
        return JSONResponse(status_code=422, content={
            "error": "INVALID_INPUT", "message": f"{where or 'request'}: {first.get('msg', 'invalid')}",
            "detail": f"correct the field '{where}' and resend"})

    # ------------------------------------------------------------- platform's own status

    @app.get("/health")
    def health():
        p = plat()
        ok = p.store.healthy()
        body = {"platform": "up" if ok else "degraded", "store": "ok" if ok else "unreachable",
                "reading": p.reading, "db": p.db_path, "incidents": len(p.store.incident_ids()) if ok else None,
                "note": "the platform's status and history come from its own store, not from the monitored service"}
        return JSONResponse(status_code=200 if ok else 503, content=body)

    @app.get("/")
    def ui():
        return FileResponse(STATIC / "index.html")

    # ------------------------------------------------------------- reference data

    @app.get("/scenarios")
    def scenarios():
        return plat().scenarios.list()

    @app.get("/services")
    def services(scenario: str = Query("A")):
        ctx = plat().scenarios.load(scenario).context
        return [{"id": s.id, "owner": s.owner, "edge_path": s.edge_path} for s in ctx.services.values()]

    @app.get("/slo")
    def slo():
        s = plat().service.slo
        return {"service": s.service, "objective": s.objective, "window_days": s.window_days,
                "measured_at": s.measured_at, "long_window_fill": s.long_window_fill,
                "exclusions": [{"id": r.id, "enabled": r.enabled, "match": dict(r.match),
                                "metric_match": dict(r.metric_match or {})} for r in s.exclusions],
                "burn_rate_ladder": [{"tier": t.tier, "long_seconds": t.long_seconds,
                                      "short_seconds": t.short_seconds, "factor": t.factor, "action": t.action}
                                     for t in s.ladder]}

    @app.get("/observations")
    def observations(scenario: str, limit: int = Query(50, ge=0, le=1000)):
        b = plat().scenarios.load(scenario)
        tel = b.telemetry
        return {
            "scenario": b.id, "window": {"start": tel.window.start.isoformat(), "end": tel.window.end.isoformat()},
            "request_observations": {"count": len(tel.observations),
                                     "sample": [_obs(o) for o in tel.observations[:limit]]},
            "metric_series": [{"id": m.id, "name": m.source_name or m.name, "labels": dict(m.labels),
                               "value": m.value} for m in tel.metrics],
            "log_lines": [{"id": l.id, "timestamp": l.timestamp.isoformat(), "service": l.service,
                           "level": l.level, "message": l.message} for l in b.evidence.logs],
            "trace_spans": [{"id": s.id, "service": s.service, "status": s.http_status,
                             "response_flags": s.response_flags, "upstream": s.upstream} for s in b.evidence.spans],
        }

    @app.get("/revisions")
    def revisions(scenario: str, repository: Optional[str] = None, path: Optional[str] = None):
        b = plat().scenarios.load(scenario)
        out = [{"id": c.id, "source": c.source, "repository": c.repository, "path": c.path,
                "object": c.object_ref, "field": c.field, "previous_value": c.previous_value,
                "current_value": c.current_value, "commit": c.change_ref, "author": c.author,
                "message": c.message, "committed_at": c.committed_at.isoformat(),
                "effective_at": c.effective_at.isoformat()}
               for c in b.evidence.changes
               if (repository is None or c.repository == repository) and (path is None or c.path == path)]
        if (repository or path) and not out:
            raise NotFound("no revision matches that repository and path",
                           detail="check the repository and path; no other revision is substituted")
        return out

    # ------------------------------------------------------------- incidents

    @app.get("/incidents")
    def incidents(status: Optional[str] = None, severity: Optional[str] = None):
        return plat().service.list(status=status, severity=severity)

    @app.post("/incidents", status_code=201)
    def open_incident(body: OpenIncident):
        svc = plat().service
        return svc.get(svc.open_incident(body.scenario, body.actor))

    @app.get("/incidents/{incident_id}")
    def incident(incident_id: str):
        return plat().service.get(incident_id)

    @app.post("/incidents/{incident_id}/attribution")
    def attribution(incident_id: str, body: AttributionDecision):
        claimed = {"object": f"{body.object_kind}/{body.object_name}" if body.object_kind and body.object_name
                   else None, "previous_value": body.previous_value, "current_value": body.current_value}
        svc = plat().service
        svc.confirm_attribution(incident_id, body.actor, body.role, change_event=body.change_event,
                                workload=body.workload, kind=body.kind, note=body.note, field=body.field,
                                claimed=claimed, ruled_out=tuple(body.ruled_out))
        return svc.get(incident_id)

    @app.patch("/incidents/{incident_id}")
    def patch(incident_id: str, body: SeverityChange):
        svc = plat().service
        svc.change_severity(incident_id, body.actor, body.role, body.severity, body.reason)
        return svc.get(incident_id)

    @app.post("/incidents/{incident_id}/plans", status_code=201)
    def plan(incident_id: str, body: PlanRequest = PlanRequest()):
        svc = plat().service
        return {"plan": svc.plan(incident_id, body.actor, body.role), "incident": svc.get(incident_id)}

    @app.post("/incidents/{incident_id}/approvals")
    def approvals(incident_id: str, body: ApprovalDecision):
        svc = plat().service
        svc.decide_approval(incident_id, body.idempotency_key, body.actor, body.role, body.decision, body.note)
        return svc.get(incident_id)

    @app.post("/incidents/{incident_id}/actions")
    def actions(incident_id: str, body: ActionRequest):
        out = plat().service.execute(incident_id, body.idempotency_key, body.actor, body.role, body.dry_run)
        return out  # 200 for both the first application and a replay (with "replayed": true)

    @app.post("/incidents/{incident_id}/verification")
    def verification(incident_id: str, body: VerificationRequest = VerificationRequest()):
        return plat().service.verify(incident_id, body.actor, body.role)

    @app.post("/incidents/{incident_id}/closure")
    def closure(incident_id: str, body: Closure):
        return plat().service.close(incident_id, body.actor, body.role, body.note)

    @app.post("/incidents/{incident_id}/resume")
    def resume(incident_id: str, body: Resume):
        return plat().service.resume(incident_id, body.actor, body.role, body.note)

    @app.post("/incidents/{incident_id}/reopen")
    def reopen(incident_id: str, body: Reopen):
        svc = plat().service
        svc.reopen(incident_id, body.actor, body.role, body.reason)
        return svc.get(incident_id)

    # ------------------------------------------------------------- agent (R15) and human control (R16)

    @app.get("/control")
    def control():
        return plat().service.control()

    @app.post("/control/kill-switch")
    def kill_switch(body: KillSwitch):
        return plat().service.set_kill_switch(body.on, body.actor, body.role, body.reason)

    @app.post("/control/autonomy")
    def autonomy(body: AutonomyChange):
        return plat().service.set_autonomy(body.action, body.level, body.actor, body.role, body.reason)

    @app.post("/incidents/{incident_id}/agent/run")
    def agent_run(incident_id: str, body: AgentRun = AgentRun()):
        p = plat()
        p.service.get(incident_id)  # 404 before anything runs
        return p.agent(body.reasoner).run(incident_id)

    @app.post("/incidents/{incident_id}/takeover")
    def takeover(incident_id: str, body: Resume):
        svc = plat().service
        svc.take_over(incident_id, body.actor, body.role, body.note)
        return svc.get(incident_id)

    @app.post("/incidents/{incident_id}/plans/edit")
    def edit_plan(incident_id: str, body: PlanEdit):
        svc = plat().service
        step = svc.edit_plan(incident_id, body.idempotency_key, body.to_value, body.actor, body.role, body.reason)
        return {"step": step, "incident": svc.get(incident_id)}

    @app.get("/incidents/{incident_id}/trajectory")
    def trajectory(incident_id: str):
        """Every agent run, step by step: input digest, reasoning summary, tool, arguments, result,
        guardrail decisions, duration and tokens; plus flagged inputs."""
        hist = plat().service.history(incident_id)
        runs: dict[str, dict] = {}
        for h in hist:
            d = h["data"]
            if h["type"] == "agent_step":
                runs.setdefault(d["run"], {"run": d["run"], "steps": []})["steps"].append({"seq": h["seq"],
                                                                                          "at": h["at"], **d})
            elif h["type"] == "agent_stopped":
                runs.setdefault(d["run"], {"run": d["run"], "steps": []})["summary"] = d
        flags = [{"seq": h["seq"], "at": h["at"], **h["data"]} for h in hist if h["type"] == "input_flagged"]
        return {"incident": incident_id, "runs": list(runs.values()), "flagged_inputs": flags}

    # ------------------------------------------------------------- Part II: query ports and the 8-stage chain

    @app.get("/advanced/scenarios")
    def advanced_scenarios():
        return plat().telemetry.list()

    @app.get("/advanced/{scenario_id}/analysis")
    def advanced_analysis(scenario_id: str):
        """Collect -> Observe -> Correlate -> Attribute -> Decide -> Verify over the configured query ports."""
        p = plat()
        out = run_pipeline(p.telemetry.load(scenario_id), p.slis, p.ladder, p.analysis)
        out["adapters"] = p.telemetry.ports
        return out

    @app.get("/advanced/{scenario_id}/slo")
    def advanced_slo(scenario_id: str):
        p = plat()
        return evaluate_all(p.slis, p.telemetry.load(scenario_id).metrics, p.ladder)

    @app.get("/slo/export")
    def slo_export(format: Literal["prometheus", "openslo"] = Query("prometheus")):
        p = plat()
        import yaml  # the adapter layer may know YAML; the core returns plain dicts
        if format == "prometheus":
            text = yaml.safe_dump(prometheus_rules(p.slis, p.ladder), sort_keys=False, width=160)
        else:
            text = yaml.safe_dump_all(openslo(p.slis, p.ladder), sort_keys=False, width=160)
        return PlainTextResponse(text, media_type="application/yaml")

    @app.get("/telemetry/adapters")
    def telemetry_adapters():
        return plat().telemetry.status()

    @app.post("/telemetry/adapters")
    def telemetry_swap(body: PortSwap):
        p = plat()
        p.telemetry.swap(body.port, body.adapter)
        return p.telemetry.status()

    @app.post("/approvals/expire")
    def expire():
        return {"escalated": plat().service.expire_approvals()}

    @app.get("/history/{entity_id:path}")
    def history(entity_id: str):
        """History for an incident, or for one plan or action (by plan id or idempotency key)."""
        svc = plat().service
        if entity_id.startswith("INC-"):
            return svc.history(entity_id)
        hits = []
        for iid in svc.store.incident_ids():
            for h in svc.history(iid):
                data = h["data"]
                if entity_id in (data.get("plan_id"), data.get("idempotency_key")):
                    hits.append({"incident": iid, **h})
        if not hits:
            raise NotFound(f"no history for {entity_id}", detail="use an incident id, plan id or idempotency key")
        return hits

    return app


def _obs(o) -> dict[str, Any]:
    return {"id": o.id, "timestamp": o.timestamp.isoformat(), "route": o.route, "service": o.service,
            "outcome": o.outcome, "attempt_number": o.attempt_number, "is_canary": o.is_canary,
            "mesh_rejected": o.mesh_rejected, "latency_ms": o.latency_ms}


app = create_app()
