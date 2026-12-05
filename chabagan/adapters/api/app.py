"""HTTP adapter (statement Section 11 suggested endpoints).

Thin by design: it parses requests, calls the IncidentService and maps typed
domain errors to HTTP. Every error body has the Section 12 shape
{"error", "message", "detail"} (plus "state" when a record was left as it was).

Identity: by default (demo mode) the caller states actor and role in the
request body and is believed. With CHABAGAN_OPERATOR_TOKENS set, both come from
a bearer token and a body that claims otherwise is refused (see auth.py). The
service refuses the agent identity for human decisions in either mode.

    uvicorn chabagan.adapters.api.app:app --port 8000
"""
from __future__ import annotations

import logging
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from chabagan.adapters.api.auth import OperatorAuth, local_only_from_env, operators_from_env
from chabagan.adapters.custom_source import FAILURES, MAX_REQUESTS
from chabagan.adapters.custom_source import template as custom_template
from chabagan.adapters.policy_yaml import load_agent_settings
from chabagan.bootstrap import Platform, build
from chabagan.core.errors import DomainError, InvalidInput, NotFound, Unavailable
from chabagan.core.incident import scoped_key
from chabagan.core.learning import calibration, load_feedback, pir_advanced, pir_incident, record_feedback
from chabagan.core.metrics import Family, own_exclusion, request_families, service_families, work_families
from chabagan.core.metrics import render as render_metrics
from chabagan.core.selfobs import RequestLog, deadman, eval_page_burn, eval_self_heal
from chabagan.core.slo72 import evaluate_all, openslo, prometheus_rules

STATIC = Path(__file__).parent / "static"


class Actor(BaseModel):
    actor: str = Field(min_length=1, description="who is acting")
    role: str = Field(min_length=1, description="their role, e.g. sre-oncall")


class OpenIncident(BaseModel):
    scenario: str = Field(min_length=1)
    actor: Optional[str] = None


class CustomChange(BaseModel):
    object_kind: str = Field(min_length=1, description="e.g. DestinationRule")
    object_name: str = Field(min_length=1, description="e.g. ledger-service")
    field: str = Field(min_length=1, description="e.g. trafficPolicy.connectionPool.tcp.maxConnections")
    previous_value: Optional[str] = None
    current_value: Optional[str] = None
    author: Optional[str] = None
    minutes_ago: float = Field(0, ge=0, description="how long before the end of the window it took effect")
    message: str = ""
    commit_sha: Optional[str] = None
    repository: Optional[str] = None


class CustomSummary(BaseModel):
    """A few stated facts about an incident; the platform works the rest out from them."""
    title: str = ""
    total_requests: int = Field(ge=1, le=MAX_REQUESTS)
    failed_requests: int = Field(ge=0)
    other_failed: int = Field(0, ge=0, description="user-visible failures besides the canary or rate-limited ones")
    window_minutes: int = Field(5, ge=1, le=60)
    failure: str = Field("unknown", description="how the failures looked at the proxy: " + ", ".join(FAILURES))
    upstream: str = "ledger-service"
    route: str = "/v1/payments/charge"
    pod: Optional[str] = None
    retry_attempts: int = Field(2, ge=1, le=5)
    self_heal: bool = Field(False, description="a self-healing GitOps controller watches the changed repository")
    omit_logs: bool = Field(False, description="omit log lines so the evidence gate sees missing logs")
    omit_traces: bool = Field(False, description="omit trace spans so the evidence gate sees missing spans")
    change: Optional[CustomChange] = None


class CustomScenario(BaseModel):
    """Exactly one of `summary` (stated facts) or `data` (a full compact scenario document)."""
    actor: Optional[str] = None
    role: Optional[str] = None
    title: str = ""
    summary: Optional[CustomSummary] = None
    data: Optional[dict[str, Any]] = None


class AttributionDecision(Actor):
    decision: Literal["confirm", "correct", "decline"] = "confirm"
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
    severity: Optional[str] = None
    status: Optional[str] = None
    reason: str = Field(min_length=1)


class PlanRequest(BaseModel):
    actor: Optional[str] = None
    role: str = "platform"


class ApprovalDecision(Actor):
    idempotency_key: str = Field(min_length=1)
    # A named human posting the key of one action is the approval; null, empty or any other value is refused.
    decision: Literal["approve", "reject", "escalate"] = "approve"
    acknowledged: Optional[bool] = None  # when sent with an approval it must be true
    note: str = ""


class ActionRequest(BaseModel):
    idempotency_key: str = Field(min_length=1)
    actor: str = Field(min_length=1)
    role: str = "platform"
    dry_run: bool = False
    # optional; the plan step is found by its key, and a value here that differs from that step is a conflict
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


class SloChange(Actor):
    reason: str = Field(min_length=1)
    objective: Optional[float] = Field(None, gt=0, lt=1, description="a fraction, e.g. 0.999")
    exclusions: Optional[dict[str, bool]] = Field(None, description="rule id -> enabled")
    long_window_fill: Optional[Literal["assume_same_rate", "assume_clean"]] = None
    reset: bool = Field(False, description="go back to config/slo.yaml")


class AgentRun(BaseModel):
    reasoner: Optional[Literal["rules", "llm", "fault"]] = None


class PortSwap(BaseModel):
    port: Literal["metrics", "logs", "traces", "changes"]
    adapter: str = Field(min_length=1)


class ReleaseStart(Actor):
    version: str = Field(min_length=1)
    message: str = ""


class SagaStart(Actor):
    scenario: str = Field(min_length=1)


class SagaDecision(Actor):
    decision: Literal["approve", "reject"] = "approve"
    note: str = ""


class SagaAbort(Actor):
    reason: str = Field(min_length=1)


class Feedback(Actor):
    scenario: str = Field(min_length=1)
    verdict: Literal["confirm", "correct", "abstain_right", "abstain_wrong"]
    change_id: Optional[str] = None
    reason: str = Field(min_length=1)


class PlanEdit(Actor):
    idempotency_key: str = Field(min_length=1)
    to_value: str = Field(min_length=1)
    reason: str = Field(min_length=1)


def create_app(platform: Optional[Platform] = None,
               operators: Optional[dict[str, tuple[str, str]]] = None,
               local_only: Optional[bool] = None) -> FastAPI:
    """operators: {token: (actor, role)}. None reads CHABAGAN_OPERATOR_TOKENS; empty means demo mode.
    local_only: demo mode answers only callers on this machine. None reads CHABAGAN_DEMO_LOCAL_ONLY (off)."""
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

    # ------------------------------------------------------------- identity (optional; off in demo mode)
    # Added before the request observer, so it sits inside it: a refused request is still measured.
    known = operators_from_env() if operators is None else operators
    local = local_only_from_env() if local_only is None else local_only
    app.add_middleware(OperatorAuth, operators=known, local_only=local)

    @app.get("/identity")
    def identity(request: Request):
        """Whether operator tokens are required here, and who the presented token belongs to."""
        ident = OperatorAuth(None, known).identify(request.headers.get("authorization", "")) if known else None
        return {"required": bool(known), "authenticated": ident is not None,
                "actor": ident[0] if ident else None, "role": ident[1] if ident else None,
                "note": "role comes from the token" if known else
                        "demo mode: actor and role are stated by the caller and are not verified" + (
                            "; accepted only from this machine" if local else "")}

    # ------------------------------------------------------------- R13: every request measured and traced

    @app.middleware("http")
    async def observe_requests(request: Request, call_next):
        p = plat()
        route = request.url.path
        t0 = time.perf_counter()
        status = 500
        fault = p.fault  # a declared, injected defect of the version this instance runs (config/releases.yaml)
        if fault and route.startswith(str(fault.get("route_prefix") or "/__none__")):
            p.fault_hits += 1
            if p.fault_hits % int(fault.get("every", 1)) == 0:
                status = int(fault.get("status", 500))
                ms = (time.perf_counter() - t0) * 1000
                p.requests.count(_route_key(request), status, ms)
                p.requests.record(_route_key(request), status, ms)
                p.request_log.record(_route_key(request), status, ms)
                return JSONResponse(status_code=status, headers={"X-Served-By": p.instance}, content={
                    "error": "INJECTED_DEFECT", "message": f"version {p.version} fails this route (declared demo "
                    f"defect, config/releases.yaml)", "version": p.version, "instance": p.instance})
        try:
            with p.tracer.span(f"http.{request.method} {route}", {"http.method": request.method,
                                                                 "url.path": route, "instance": p.instance,
                                                                 "x_request_id": request.headers.get(
                                                                     "x-request-id", "")}) as span:
                response = await call_next(request)
                status = response.status_code
                span.attributes["http.status_code"] = status
        finally:
            ms = (time.perf_counter() - t0) * 1000
            key = _route_key(request)
            p.requests.count(key, status, ms, own_exclusion(key, RequestLog.SKIP))
            if not route.startswith(("/metrics", "/meta/spans")):
                p.requests.record(key, status, ms)
                p.request_log.record(key, status, ms)
        response.headers["X-Served-By"] = p.instance
        return response

    # ------------------------------------------------------------- platform's own status (R17)

    @app.get("/health")
    def health():
        """Liveness plus a summary. 503 only when the store itself is unreachable."""
        p = plat()
        ok = p.store.healthy()
        body = {"platform": "up" if ok else "degraded", "instance": p.instance, "version": p.version,
                "store": "ok" if ok else "unreachable",
                "reading": p.reading, "reasoner": p.reasoner_name,
                "model": p.reader.status() if p.reader is not None else None,
                "db": p.db_path, "incidents": len(p.service.incident_ids()) if ok else None,
                "note": "the platform's status and history come from its own store, not from the monitored service"}
        return JSONResponse(status_code=200 if ok else 503, content=body)

    @app.get("/ready")
    def ready():
        """Readiness from dependency state. Not ready (503) only when this instance cannot write its store
        and audit trail (fail-closed: no action may run then). Everything else degrades, and is labelled."""
        p = plat()
        deps: dict[str, Any] = {"store": "ok" if p.store.healthy() else "unreachable"}
        now = p.clock.now()
        if deps["store"] == "ok":
            m = p.runtime.get("meta", {})
            dm = deadman(p.store.heartbeats(), now, float(m.get("worker_stall_seconds", 30)))
            deps["worker"] = "ok" if dm["any_alive"] else (
                "embedded (starts on first queued action)" if p.runtime.get("worker", {}).get("mode") == "embedded"
                else "stalled: queued work waits; the API stays up")
            deps["outbox"] = p.store.outbox_stats(now)
        tel = p.telemetry.status()
        deps["telemetry"] = {k: v["state"] for k, v in tel.get("breakers", {}).items()}
        deps["llm"] = p.llm_breaker.state
        deps["git"] = p.git.status().get("git") or "unavailable"
        degraded = [k for k, v in deps["telemetry"].items() if v != "closed"]
        degraded += ["llm (rules fallback)"] if deps["llm"] != "closed" else []
        degraded += ["worker"] if str(deps.get("worker", "")).startswith("stalled") else []
        is_ready = deps["store"] == "ok"
        body = {"ready": is_ready, "instance": p.instance, "dependencies": deps,
                "mode": "read-only (store unreachable: actions refused)" if not is_ready else (
                    "degraded: " + ", ".join(degraded) if degraded else "normal")}
        return JSONResponse(status_code=200 if is_ready else 503, content=body)

    @app.get("/")
    def ui():
        return FileResponse(STATIC / "index.html")

    # ------------------------------------------------------------- reference data

    @app.get("/scenarios")
    def scenarios():
        return plat().scenarios.list()

    @app.get("/scenarios/custom")
    def custom_scenarios():
        """Telemetry operators supplied. Open an incident on one with POST /incidents {"scenario": "<id>"}."""
        return plat().scenarios.custom()

    @app.get("/scenarios/custom/template")
    def custom_scenario_template():
        """The failure types a summary may state, and a small document to edit and send back as `data`."""
        return {"failure_types": {k: {"response_flag": v[0], "status": v[1]} for k, v in FAILURES.items()},
                "max_requests": MAX_REQUESTS, "data": custom_template()}

    @app.post("/scenarios/custom", status_code=201)
    def add_custom_scenario(body: CustomScenario):
        """Store operator-supplied telemetry as CUSTOM-<n>. Nothing is analysed or decided here."""
        if (body.summary is None) == (body.data is None):
            raise InvalidInput("send exactly one of summary or data",
                               detail="summary: stated facts; data: a full compact scenario document")
        src = plat().scenarios
        if body.summary is not None:
            return src.add_summary(body.summary.model_dump(exclude_none=True), body.actor)
        return src.add_document(body.data, body.title, body.actor)

    @app.get("/services")
    def services(scenario: str = Query("A")):
        ctx = plat().scenarios.load(scenario).context
        return [{"id": s.id, "owner": s.owner, "edge_path": s.edge_path} for s in ctx.services.values()]

    def _slo_view() -> dict:
        svc = plat().service
        s, base = svc.effective_slo(), svc.slo
        changes = [c for c in svc.control()["changes"] if c["type"] == "slo_changed"]
        return {"service": s.service, "objective": s.objective, "window_days": s.window_days,
                "measured_at": s.measured_at, "long_window_fill": s.long_window_fill,
                "budgeting_method": s.budgeting_method,
                "overridden": (s.objective, s.long_window_fill, [r.enabled for r in s.exclusions]) != (
                    base.objective, base.long_window_fill, [r.enabled for r in base.exclusions]),
                "configured": {"objective": base.objective, "long_window_fill": base.long_window_fill,
                               "exclusions": {r.id: r.enabled for r in base.exclusions}},
                "changes": changes[-10:],
                "exclusions": [{"id": r.id, "enabled": r.enabled, "match": dict(r.match),
                                "metric_match": dict(r.metric_match or {})} for r in s.exclusions],
                "burn_rate_ladder": [{"tier": t.tier, "long_seconds": t.long_seconds,
                                      "short_seconds": t.short_seconds, "factor": t.factor, "action": t.action}
                                     for t in s.ladder]}

    @app.get("/slo")
    def slo():
        """The SLO in use: config/slo.yaml with the operator's latest settings applied."""
        return _slo_view()

    @app.post("/slo")
    def change_slo(body: SloChange):
        """Change the objective, exclusions or long-window assumption. No restart, no re-ingest: the same
        stored telemetry is evaluated with the new settings from the next read on, on every instance."""
        plat().service.set_slo(body.actor, body.role, body.reason, body.objective, body.exclusions,
                               body.long_window_fill, body.reset)
        return _slo_view()

    @app.get("/slo/evaluate")
    def slo_evaluate(scenario: str):
        return plat().service.evaluate(scenario)

    @app.get("/slo/budget")
    def slo_budget():
        return plat().service.budget_view()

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
            "log_lines": [{"id": ln.id, "timestamp": ln.timestamp.isoformat(), "service": ln.service,
                           "level": ln.level, "message": ln.message} for ln in b.evidence.logs],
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
        iid = svc.open_incident(body.scenario, body.actor)
        _read_evidence(iid)
        return svc.get(iid)

    def _read_evidence(incident_id: str):
        """Section 7: the model's reading. Opening an incident never fails because the model did."""
        try:
            return plat().read_evidence(incident_id)
        except DomainError:
            raise
        except Exception as exc:  # noqa: BLE001 - the reading is an addition, never a precondition
            logging.getLogger("chabagan.api").warning("evidence reading failed for %s: %s", incident_id, exc)
            return None

    @app.post("/incidents/{incident_id}/reading")
    def read_again(incident_id: str):
        """Ask the model to read the evidence again (for example after the model came back)."""
        plat().service.get(incident_id)
        out = _read_evidence(incident_id)
        if out is None:
            return {"status": "not_configured", "reason": "no language model is configured (CHABAGAN_REASONER=llm); "
                    "log lines are read with the phrase table"}
        return out

    @app.get("/incidents/{incident_id}")
    def incident(incident_id: str):
        return plat().service.get(incident_id)

    @app.post("/incidents/{incident_id}/attribution")
    def attribution(incident_id: str, body: AttributionDecision):
        svc = plat().service
        if body.decision == "decline":
            svc.decline_attribution(incident_id, body.actor, body.role, body.note)
            return svc.get(incident_id)
        claimed = {"object": f"{body.object_kind}/{body.object_name}" if body.object_kind and body.object_name
                   else None, "previous_value": body.previous_value, "current_value": body.current_value}
        svc.confirm_attribution(incident_id, body.actor, body.role, change_event=body.change_event,
                                workload=body.workload, kind=body.kind, note=body.note, field=body.field,
                                claimed=claimed, ruled_out=tuple(body.ruled_out))
        return svc.get(incident_id)

    @app.patch("/incidents/{incident_id}")
    def patch(incident_id: str, body: SeverityChange):
        svc = plat().service
        if body.severity is None and body.status is None:
            raise InvalidInput("severity or status is required", detail="name the field to change")
        if body.severity is not None:
            svc.change_severity(incident_id, body.actor, body.role, body.severity, body.reason)
        if body.status is not None:
            if body.status != "NEEDS_REVIEW":
                raise InvalidInput(f"status {body.status!r} cannot be set via PATCH",
                                   detail="only NEEDS_REVIEW is supported here")
            svc.send_to_review(incident_id, body.actor, body.role, body.reason)
        return svc.get(incident_id)

    @app.post("/incidents/{incident_id}/plans", status_code=201)
    def plan(incident_id: str, body: PlanRequest = PlanRequest()):
        svc = plat().service
        return {"plan": svc.plan(incident_id, body.actor, body.role), "incident": svc.get(incident_id)}

    @app.post("/incidents/{incident_id}/approvals")
    def approvals(incident_id: str, body: ApprovalDecision):
        svc = plat().service
        if body.decision == "approve" and body.acknowledged is False:
            raise InvalidInput("an approval cannot carry acknowledged=false",
                               detail="send acknowledged=true (or omit it) with decision=approve, or decide reject")
        svc.decide_approval(incident_id, body.idempotency_key, body.actor, body.role, body.decision, body.note)
        return svc.get(incident_id)

    @app.post("/incidents/{incident_id}/actions")
    def actions(incident_id: str, body: ActionRequest):
        """Admit and queue (Transactional Outbox); the worker applies it. Waits briefly for the outcome:
        200 with the outcome (or a replay), 202 when the worker has not finished yet."""
        p = plat()
        p.service.check_request(incident_id, body.idempotency_key, body.actor, body.action, body.target, body.plan_id)
        if body.dry_run:
            return p.service.execute(incident_id, body.idempotency_key, body.actor, body.role, True)
        out = p.service.queue_execution(incident_id, body.idempotency_key, body.actor, body.role)
        if not out.get("queued"):
            return out  # a replay, answered from the stored outcome
        p.ensure_worker()
        deadline = time.monotonic() + float(p.runtime.get("worker", {}).get("action_wait_seconds", 10))
        key = f"exec:{scoped_key(incident_id, body.idempotency_key)}"
        while time.monotonic() < deadline:
            rec = p.store.outbox_by_key(key)
            if rec and rec.status in ("done", "dead"):
                res = dict(rec.result or {})
                if res.get("refused") or rec.status == "dead":
                    return JSONResponse(status_code=409, content={
                        "error": res.get("error", "ACTION_NOT_APPLIED"), "message": res.get("refused") or
                        res.get("error", "the worker could not apply the action"), "detail": res.get("detail", ""),
                        "state": p.service.get(incident_id)["status"]})
                return res
            time.sleep(0.05)
        return JSONResponse(status_code=202, content=out | {"note": "queued for the worker; poll the incident"})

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
        b = load_agent_settings()[0]  # the limits every run is held to (config/agent.yaml)
        return {"incident": incident_id, "runs": list(runs.values()), "flagged_inputs": flags,
                "budgets": {"steps": b.max_agent_steps, "tool_calls": b.max_tool_calls, "tokens": b.max_tokens,
                            "identical_plans": b.max_identical_plans, "seconds": b.max_wall_clock_seconds}}

    # ------------------------------------------------------------- Part II: query ports and the 8-stage chain

    @app.get("/advanced/scenarios")
    def advanced_scenarios():
        return plat().telemetry.list()

    @app.get("/advanced/{scenario_id}/analysis")
    def advanced_analysis(scenario_id: str):
        """Collect -> Observe -> Correlate -> Attribute -> Decide -> Verify over the configured query ports,
        with earlier operator corrections applied (R14) and a span per stage (R13)."""
        p = plat()
        out = p.advanced(scenario_id)
        out["adapters"] = p.telemetry.ports
        out["sagas"] = [s for s in (p.sagas.view(i) for i in p.sagas.ids()) if s["scenario"] == scenario_id]
        return out

    @app.get("/advanced/{scenario_id}/pir", response_class=PlainTextResponse)
    def advanced_pir(scenario_id: str):
        p = plat()
        a = p.advanced(scenario_id)
        sagas = [s for s in (p.sagas.view(i) for i in p.sagas.ids()) if s["scenario"] == scenario_id]
        alerts = [x for x in p.alerts.view()["alerts"] if x["scope"].startswith(scenario_id + ":")]
        return PlainTextResponse(pir_advanced(a, sagas[-1] if sagas else None, alerts), media_type="text/markdown")

    # ------------------------------------------------------------- R11: Git remediation saga

    @app.get("/sagas")
    def sagas():
        p = plat()
        return [{k: v[k] for k in ("saga_id", "scenario", "status", "current", "scenario_time")}
                for v in (p.sagas.view(i) for i in p.sagas.ids())]

    @app.post("/sagas", status_code=201)
    def saga_start(body: SagaStart):
        p = plat()
        out = p.sagas.start(body.scenario, body.actor, body.role)
        p.ensure_worker()
        return out

    @app.get("/sagas/{saga_id}")
    def saga(saga_id: str):
        p = plat()
        v = p.sagas.view(saga_id)
        v["repository_log"] = p.git.log(saga_id)
        v["outbox"] = [m.__dict__ for m in p.store.outbox_messages(saga_id, 50)]
        return v

    @app.post("/sagas/{saga_id}/approval")
    def saga_approval(saga_id: str, body: SagaDecision):
        p = plat()
        out = p.sagas.decide(saga_id, body.actor, body.role, body.decision == "approve", body.note)
        p.ensure_worker()
        return out

    @app.post("/sagas/{saga_id}/abort")
    def saga_abort(saga_id: str, body: SagaAbort):
        p = plat()
        out = p.sagas.abort(saga_id, body.actor, body.role, body.reason)
        p.ensure_worker()
        return out

    # ------------------------------------------------------------- outbox, worker, R13 meta

    @app.get("/outbox")
    def outbox(limit: int = Query(50, ge=1, le=500)):
        p = plat()
        return {"stats": p.store.outbox_stats(p.clock.now()),
                "messages": [m.__dict__ for m in p.store.outbox_messages(None, limit)]}

    @app.get("/meta")
    def meta():
        p = plat()
        tick = p.meta_tick()
        return {"instance": p.instance, "slo": p.requests.slo(), "deadman": tick["deadman"],
                "worker_alert": {k: tick[k] for k in ("firing", "reason")},
                "outbox": p.store.outbox_stats(p.clock.now()), "spans": p.tracer.summary(),
                "llm": p._llm.status() if p._llm else {"breaker": p.llm_breaker.record()},
                "telemetry": p.telemetry.status(), "exporter": p.exporter.status() if p.exporter else None,
                "alerts": p.alerts.view()}

    @app.get("/meta/requests")
    def meta_requests(since: Optional[datetime] = None):
        """This instance's own recent requests and error lines, stamped with its version (14A gate input)."""
        return plat().request_log.since(since)

    @app.get("/platform")
    def platform_health():
        """Live self-observing platform health: outbox, actions, sliding-window HTTP, alerts, heartbeats & pipeline."""
        p = plat()
        now = p.clock.now()
        try:
            p.store.beat(f"api:{p.instance}", now, {"version": p.version})
        except Exception:
            pass
        store_ok = p.store.healthy()
        try:
            tick = p.meta_tick()
            outbox_data = p.store.outbox_stats(now)
            actions_data = p.store.action_counts() if hasattr(p.store, "action_counts") else {
                "executed": 0, "failed": 0, "refused": 0, "replayed": 0}
            beats = p.store.heartbeats()
        except Exception:
            tick = {"alerts": p.alerts.view(), "deadman": {"workers": {}}}
            outbox_data = {"depth": 0, "pending": 0, "claimed": 0, "oldest_ready_age_seconds": 0.0,
                           "done": 0, "dead": 0}
            actions_data = {"executed": 0, "failed": 0, "refused": 0, "replayed": 0}
            beats = {}
        api_instances = {
            k.removeprefix("api:"): {"age_seconds": round((now - ts).total_seconds(), 1),
                                     "alive": (now - ts).total_seconds() <= 20.0, "info": info}
            for k, (ts, info) in beats.items() if k.startswith("api:")}
        workers = {
            k.removeprefix("worker:"): {"age_seconds": round((now - ts).total_seconds(), 1),
                                        "alive": (now - ts).total_seconds() <= 20.0, "info": info}
            for k, (ts, info) in beats.items() if k.startswith("worker:")}
        raw_alerts = (tick.get("alerts") or p.alerts.view()).get("alerts", [])
        worker_hist = next((a.get("history", []) for a in raw_alerts
                            if a.get("alert") == "worker-stalled-or-queue-age"), [])
        any_worker = any(w["alive"] for w in workers.values())
        embedded = p.runtime.get("worker", {}).get("mode", "embedded") == "embedded"
        thread = getattr(p, "_worker_thread", None)
        # embedded mode has no separate worker to go silent: the dead-man's switch watches the
        # in-process thread instead, which only has to be running while something is queued
        embedded_ok = embedded and ((thread is not None and thread.is_alive()) or outbox_data["depth"] == 0)
        backlog_firing = outbox_data["oldest_ready_age_seconds"] > 30 or outbox_data["depth"] > 25
        alerts_list = [
            {"alert": "WorkerHeartbeatStale", "state": "ok" if any_worker or embedded_ok else "firing",
             "worker_mode": "embedded" if embedded else "external",
             "since": next((w["info"].get("started_at") for w in workers.values() if w["alive"]), None) or (
                 worker_hist[-1]["at"] if worker_hist else now.isoformat()),
             "condition": ("embedded worker thread not running while work is queued" if embedded and not workers
                           else "no worker heartbeat newer than 20 s"), "window": "last 20 s",
             "recover_when": "a worker heartbeat arrives", "history": worker_hist[-6:]},
            {"alert": "OutboxBacklog", "state": "firing" if backlog_firing else "ok",
             "since": now.isoformat(),
             "condition": "oldest queued item older than 30 s, or more than 25 pending",
             "window": "current queue", "recover_when": "the queue drains below both limits",
             "history": []}]
        http_data = p.requests.recent_http(60) | {"store_healthy": store_ok}
        pipeline = {k: v for k, v in p.tracer.summary().items() if k != "_export"}
        return {"instance": p.instance, "outbox": outbox_data, "actions": actions_data, "http": http_data,
                "alerts": alerts_list, "api_instances": api_instances, "workers": workers,
                "pipeline": pipeline, "slo": p.requests.slo()}

    @app.get("/config/autonomy")
    def config_autonomy():
        return plat().service.control()

    @app.get("/config/adapters")
    def config_adapters():
        return plat().telemetry.status()

    # ------------------------------------------------------------- 14A: rolling release of this application

    def releases():
        p = plat()
        if p.releases is None:
            raise Unavailable("release management is not configured on this instance",
                              detail="set release.deployer (or CHABAGAN_DEPLOYER=local) and run "
                                     "scripts/release_demo.py; see config/platform.yaml")
        return p.releases

    @app.get("/releases")
    def release_list():
        p = plat()
        return {"configured": p.releases is not None, "version": p.version, "instance": p.instance,
                "deployment": [dict(i) for i in p.releases.deployer.instances()] if p.releases else [],
                "releases": p.releases.list() if p.releases else []}

    @app.post("/releases", status_code=201)
    def release_start(body: ReleaseStart):
        out = releases().start(body.version, body.actor, body.role, body.message)
        plat().ensure_worker()
        return out

    @app.get("/releases/{release_id}")
    def release_get(release_id: str):
        return releases().view(release_id)

    @app.get("/meta/spans")
    def meta_spans(limit: int = Query(100, ge=1, le=1000), prefix: str = ""):
        return plat().tracer.recent(limit, prefix)

    @app.post("/meta/alerts/replay/{scenario_id}")
    def meta_alert_replay(scenario_id: str):
        """Alerts (1) and (3) over a scenario's measured timeline; the R11 saga's verified hold clears them."""
        p = plat()
        r = p.advanced(scenario_id, keep_changes=True)
        changes = r.pop("_changes")
        sagas = [s for s in (p.sagas.view(i) for i in p.sagas.ids()) if s["scenario"] == scenario_id]
        saga_v = sagas[-1] if sagas else None
        principals = tuple(p.runtime.get("meta", {}).get("platform_principals", ["cha-bagan-ops"]))
        return {"page_burn": eval_page_burn(p.alerts, scenario_id, r, saga_v),
                "self_heal": eval_self_heal(p.alerts, scenario_id, changes, principals, saga_v),
                "alerts": [x for x in p.alerts.view()["alerts"] if x["scope"].startswith(scenario_id + ":")]}

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics():
        """Prometheus exposition for the live dashboard (14B): per service, the platform's own traffic, and
        work. The parts folded from the event store are cached for a few seconds, so a scrape never costs
        more than one pass over the audit trail however often it is scraped."""
        p = plat()
        now = p.clock.now()
        ttl = float(p.runtime.get("meta", {}).get("metrics_cache_seconds", 5))
        cached = getattr(p, "_metrics_cache", None)
        if cached is None or time.monotonic() - cached[0] >= ttl:
            views = [p.service.get(i) for i in p.service.incident_ids()]
            slos = {**p.objectives, p.service.slo.service: p.service.effective_slo().objective,
                    **{k: v.objective for k, v in p.service.slos.items()}}
            cached = (time.monotonic(), service_families(views, p.service.slo.ladder, slos),
                      {v["id"]: v["history"] for v in views}, {v["id"]: v["status"] for v in views})
            p._metrics_cache = cached
        _, per_service, histories, statuses = cached
        families = per_service + request_families(p.requests.cumulative(), p.instance, "chabagan-api")
        families += work_families(p.instance, p.store.outbox_stats(now), p.store.heartbeats(), now,
                                  float(p.runtime.get("meta", {}).get("worker_stall_seconds", 30)), histories,
                                  statuses, p.alerts.view()["alerts"])
        w = p.requests.window(5)
        extra = Family("chabagan_llm_breaker_open", "gauge", "1 while the model is bypassed (rules fallback)").add(
            int(p.llm_breaker.state != "closed"), instance=p.instance)
        info = Family("chabagan_build_info", "gauge", "Version this instance runs").add(
            1, instance=p.instance, version=p.version)
        p95 = Family("chabagan_api_latency_p95_ms_5m", "gauge",
                     "In-process p95 over the last 5 minutes (cross-check for the histogram)")
        if w["p95_ms"] is not None:
            p95.add(w["p95_ms"], instance=p.instance)
        return PlainTextResponse(render_metrics(families + [extra, info, p95]),
                                 media_type="text/plain; version=0.0.4")

    # ------------------------------------------------------------- R14: learning

    @app.post("/learn/feedback", status_code=201)
    def learn_feedback(body: Feedback):
        p = plat()
        a = p.advanced(body.scenario)
        return record_feedback(p.store, p.clock, body.scenario, a, body.actor, body.role, body.verdict,
                               body.change_id, body.reason, p.service.settings.human_roles)

    @app.get("/learn/feedback")
    def learn_feedback_list():
        return load_feedback(plat().store)

    @app.get("/learn/calibration")
    def learn_calibration(scenarios: str = Query("", description="comma-separated Part II scenarios to check")):
        p = plat()
        ids = [x for x in scenarios.split(",") if x] or [r["id"] for r in p.telemetry.list()]
        analyses = {sid: p.advanced(sid) for sid in ids}
        part1 = []
        for iid in p.service.incident_ids():
            for h in p.service.history(iid):
                if h["type"] in ("attribution_confirmed", "attribution_corrected"):
                    part1.append({"incident": iid, "outcome": "confirmed" if h["type"] == "attribution_confirmed"
                                  else "corrected"})
        return calibration(load_feedback(p.store), analyses, part1)

    @app.get("/incidents/{incident_id}/pir", response_class=PlainTextResponse)
    def incident_pir(incident_id: str):
        return PlainTextResponse(pir_incident(plat().service.get(incident_id)), media_type="text/markdown")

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
    @app.patch("/config/adapters")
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
            if not iid.startswith("INC-"):
                continue
            for h in svc.history(iid):
                data = h["data"]
                if entity_id in (data.get("plan_id"), data.get("idempotency_key")):
                    hits.append({"incident": iid, **h})
        if not hits:
            raise NotFound(f"no history for {entity_id}", detail="use an incident id, plan id or idempotency key")
        return hits

    return app


def _route_key(request: Request) -> str:
    r = request.scope.get("route")
    return f"{request.method} {getattr(r, 'path', request.url.path)}"


def _obs(o) -> dict[str, Any]:
    return {"id": o.id, "timestamp": o.timestamp.isoformat(), "route": o.route, "service": o.service,
            "outcome": o.outcome, "attempt_number": o.attempt_number, "is_canary": o.is_canary,
            "mesh_rejected": o.mesh_rejected, "latency_ms": o.latency_ms}


app = create_app()
