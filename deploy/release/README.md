# Rolling release and rollback of this application (14A)

"A rolling release and a rollback are demonstrated on your own application. The rollback path is the
same code path the platform uses for R5." (statement 14A)

```powershell
python scripts/release_demo.py          # about 3 minutes, local processes, no Docker; --keep leaves it running
```

## How it works

| Piece | Where | What it does |
|---|---|---|
| Release controller | `chabagan/core/release.py` | Stream `REL-<n>` in the event store. Each step is an outbox message handled by the worker: replace one instance, wait until it is ready, bake, read the new version's own requests, then the next instance. One release at a time. |
| Bake gate | `gate()` | The new version may fail at most `max_error_ratio` of its own requests, over at least `min_requests`. Too little traffic extends the bake (`max_bakes`), then proceeds and says it had no evidence. |
| Halt | `_halt()` | The rollout stops where it is: the instances not yet replaced keep the old version. The request records and error lines are stored as evidence, and an incident is opened. |
| The incident | `ReleaseService.bundle()` | An ordinary incident. Its bundle is the platform's own telemetry plus the release as a change event: `Deployment/chabagan-api`, field `spec.template.spec.containers[0].image`, old image, new image, who released it. |
| Indicator (R1) | `config/slo.yaml` `services.chabagan-api` | The platform's own SLO (99.5%), not the payments one. A bundle names its service; an unknown service is an error, never the default. |
| Attribution (R2) | unchanged | Failures are confined to the new version (the same reasoning as a canary subset) and a failure log names the image: attributed to the release change, with metric, log and span evidence. |
| Plan and safety (R4) | unchanged | First step `roll_back` of the image field to the previous value. A release started by a human less than 30 minutes ago is not rolled back without approval. |
| Execution (R5) | `IncidentService.execute` -> `adapters/release_remediation.py` | The same call that drives the simulated cluster is handed the real deployment through the Remediation port: queued in the outbox, applied by the worker, one idempotency key, one audit record, a replay answered from the record. Not labelled simulated. |
| Verification (R6) | `OwnDeployment.observe` | The platform's own requests since the rollback finished. Before the hold has elapsed the answer is 409 `VERIFICATION_PENDING`, not a 5xx: a pending verification is not an outage and must not count against the indicator it is verifying. |
| Deployment | `adapters/release_local.py` | `Deployer` port. Here: uvicorn processes on :8001 and :8002. A compose service or a Kubernetes Deployment would be another adapter. |

## What is real and what is injected

- Real: the processes, the rolling replacement, the readiness wait, the traffic, the gate, the incident,
  the approval, the worker, the rollback, the verification window.
- Injected (declared in `config/releases.yaml`): the defect of `v2`, which answers 500 to every second
  `/scenarios` request. It exists so a bad release can be shown on the real path.

## Measured (this machine; the raw output with timestamps is written to `data/release/demo-result.json`)

Two full runs passed; the figures are from the second (the first: 375 requests / 0 failed, 22 of 97).

| Step | Result |
|---|---|
| Good release v1 -> v1.1 | completed; 384 user requests during the rollout, 0 failed (each instance replaced while the other served) |
| Bad release v1.1 -> v2 | users saw 26 failures in 212 requests before the gate stopped it; halted after api-1: 23 of 102 requests on v2 failed (22.5% against a 5% gate); api-2 never received v2 |
| Incident | attributed to `REL-2`: `Deployment/chabagan-api` image `chabagan-api:v1.1` -> `chabagan-api:v2` |
| roll_back without approval | 409 `RECENT_HUMAN_CHANGE`; deployment unchanged |
| roll_back after approval | applied by the worker; one `action_executed` record, `simulated: false`; the same key again: `replayed: true` |
| Verification | first attempt 409 `VERIFICATION_PENDING` (hold 0 s of 15 s); then recovered, SLI 88.7% -> 100% against 99.5% |
| Closure | by a human; release `ROLLED_BACK`, incident `RESOLVED` |

## Two things the real run found that the in-memory tests could not

- The load generator first tied the route to the instance, so api-1 on v2 never received the failing
  route and its gate honestly saw 0 errors. A gate is only as good as the traffic that reaches the new
  version; the generator now sends every route to every instance.
- "Verify before the hold has elapsed" answered 503, and the platform's own indicator counted those
  503s as failures, so polling for verification made the verification fail. It is now a 409.

## Limits

- The rollback moves every instance to the previous version; it does not drain connections first
  (the client retries a refused connection on the other instance, as nginx does with
  `proxy_next_upstream`).
- The gate reads request records kept in each instance's memory (last 5000); an instance that
  restarts loses its own.
- One deployment, two instances, one host.
