# API reference and access

## What is (and is not) provided

- **No organiser-hosted API.** There is no mesh, GitOps, telemetry or model API to call. Everything runs on your own machines (statement Sections 1 and 11).
- **Telemetry** comes from `fixtures/` (Part I) and, for Part II, through the free local stack in `stack/` (Collector, Prometheus, Loki, Tempo, Grafana). See `stack/README.md`.
- **The suggested API below is for your own application.** Equivalent server actions, internal functions or another architecture are acceptable. Exact HTTP codes and routes are not separately scored; the observable workflow and the handling of invalid actions are.

## Model access (AI)

Teams arrange their own model access; the rulebook does not promise credits (statement Section 7).

| Option | Setup |
|---|---|
| Local open-weight model | e.g. Ollama on `http://localhost:11434`; set `reasoning.llm` in `starter/config/agent.example.yaml` |
| Hosted provider | Put the key in an environment variable (see `.env.example`), never in code or in git |
| No model | `reasoning.adapter: rules` keeps the workflow usable; it does not replace demonstrating the AI component |

Part II (Section 19) also asks for a `fault` Reasoning adapter that replays `fixtures/agentic/llm-faults.json` (scenario R).

If the model is unavailable, preserve the input, show the processing failure and route the record to manual review.

## Suggested endpoints (statement Section 11)

| Method | Path | Purpose |
|---|---|---|
| GET | `/services` | Service directory, owning team and edge-path membership |
| GET | `/slo` | Each service's objective, window, exclusion rules and page threshold |
| GET | `/observations` | Request observations, metric series, log lines and spans for a window |
| GET | `/incidents` | List incidents; filters may include severity, status, service |
| GET | `/incidents/{id}` | Indicator, attribution, evidence, blast radius, plan and history |
| POST | `/incidents/{id}/attribution` | Confirm an attributed cause, or decline and request review |
| PATCH | `/incidents/{id}` | Change severity with a reason, or move an incident back to review |
| POST | `/incidents/{id}/plans` | Create a remediation plan from the recovery ladder |
| POST | `/incidents/{id}/approvals` | Approve, reject or escalate a plan or a single action |
| POST | `/incidents/{id}/actions` | Execute an approved action; must be idempotent on replay |
| POST | `/incidents/{id}/verification` | Record a verified recovery, or return the incident to planning |
| POST | `/incidents/{id}/closure` | Close the incident with the recovery and budget consumed; refuses without a verification |
| GET | `/revisions` | Configuration revisions for a repository path, with author and message |
| GET | `/history/{entity_id}` | Decision history for an incident, plan or action |

AI processing may be synchronous or asynchronous. If asynchronous, keep the stored observation visible while processing; polling is sufficient.

## Errors (statement Section 12)

| Situation | Example status | Useful response |
|---|---|---|
| Empty or invalid input | 400 or 422 | Which field needs correction |
| Unknown service, mesh object, revision or incident | 404 | The record was not found; never substitute a valid identifier |
| Caller not permitted | 403 | The permission required and who holds it |
| Approval not granted | 409 | Approval is missing, the approver role, prior state retained |
| Invalid transition from the current status | 409 | The conflict and the current status, prior state retained |
| Target changed by a human too recently | 409 | The human, the time of the change, the state left in; offer review |
| Closure with no recorded verification | 409 | A verification must be recorded first |
| Replay of an already-applied idempotent action | 200 | The original outcome; the replay is recorded, the side effect is not applied twice |
| AI or telemetry source unavailable | 503 or a processing failure | Input preserved, manual-review options shown |

The three 409 cases are different failures and must be distinguishable.

Error body shape and validation order (field presence and type → identifier resolution → idempotency → authorisation and approval → state preconditions) are in Section 12. Worked request bodies are in [`examples/api/`](../examples/api/).
