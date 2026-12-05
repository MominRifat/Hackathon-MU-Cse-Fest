# Rules of evidence (14D)

One place for what was run, on what, what was expected, what was observed, and what it does not show.

Every result carries one of four labels:

| Label | Meaning here |
|---|---|
| **measured** | Observed on running processes or containers on the machine below, with timestamps in a raw result file. |
| **implemented** | Real code path, exercised by automated tests or an in-process run; no wall-clock measurement is claimed. |
| **simulated** | The platform's logic is real, but the thing it acts on is a model: the monitored cluster and its post-fix telemetry. |
| **proposed** | Designed or documented, not built or not run. Listed so it is not mistaken for a result. |

The monitored service (`payments-api`, its mesh and its GitOps controller) never exists as a real
cluster in this project: its telemetry is the supplied fixtures, and a remediation is applied to a
model of that cluster. Every verification of a monitored-service fix is therefore **simulated**, and
the record says so (`simulated: true`). The platform itself (API instances, worker, store, releases,
Prometheus, Grafana) is real, and results about it are **measured**.

## Environment

| | |
|---|---|
| Machine | one laptop, Windows 11 (10.0.26300), Intel64 Family 6 Model 140, 8 logical CPUs |
| Python | 3.12.10 |
| Runtime dependencies | `requirements.txt`: PyYAML 6.0.3, fastapi 0.138.2, uvicorn 0.49.0, pydantic 2.14.3 (pinned) |
| Development dependencies | `requirements-dev.txt`: pytest 8.3.4, httpx 0.28.1, ruff 0.17.6 (pinned) |
| Containers | Docker 29.8.0; prom/prometheus v2.54.1, grafana/grafana 11.2.2, grafana/loki 3.2.0, grafana/tempo 2.6.0, otel collector-contrib 0.111.0, nginx 1.28.0-alpine |
| Store | SQLite (WAL), one file shared by the API instances and the worker |
| Fixtures | `pset_final/fixtures`, seed 20261203, unmodified. A second set regenerated with seed 7 (`pset_final/tools/make_fixtures.py`) is used to show nothing is hard-coded. |
| Frozen commit | Each raw result file records the commit it ran on (`commit`, and `uncommitted_changes` where recorded). |
| Dates | Runs below: 2026-12-04, unless a line says 2026-12-05. |

Raw result files are written under `data/` (not committed: they are reproduced by the script named in
each section, and they contain local paths). The figures quoted here are copied from those files.

## How to reproduce everything

```powershell
pip install -r requirements-dev.txt
python -m ruff check .
python -m pytest -q tests
python scripts/scenarios_demo.py
python scripts/scenarios_demo.py --corrected
python scripts/release_demo.py
docker compose -f deploy/observability/docker-compose.yml up -d
python scripts/observability_demo.py
python scripts/latency_bench.py --base http://127.0.0.1:8001 --concurrency 8 --duration 30
```

The live telemetry path and the failover need the reference stack as well; see `deploy/live/README.md`.

## 1. Engineering quality

| Item | Where | Label |
|---|---|---|
| Module boundaries | Hexagonal: `chabagan/core` imports only the standard library and itself; adapters implement ports. Enforced by `tests/test_architecture.py`, which fails on a forbidden import. | implemented |
| Input validation at the boundary | Pydantic models on every request body; domain errors map to the Section 12 error contract (`tests/test_api.py`). | implemented |
| Configuration externalised | `config/*.yaml` for SLOs, exclusions, ladder, safety policy, telemetry paths, releases; `.env.example` holds placeholders only; `.env` is git-ignored. | implemented |
| Reproducible dependencies | Exact pins in `requirements.txt` and `requirements-dev.txt`. | implemented |
| Lint check | `python -m ruff check .` (rules E, F, W, I, B; `ruff.toml`). Observed: `All checks passed!`. Also run in `.github/workflows/ci.yml`: the run on GitHub for commit `f4414e5` completed successfully (run 13, 2026-12-05). | measured |
| State-transition test asserting on history | Many; the clearest are `tests/test_r4_r6_incident.py::test_full_chain_closes_with_budget` and `tests/test_replay_integrity.py`. | implemented |

Test suite: **468 passed** on the shipped fixtures (2026-12-05, about 6 minutes). An earlier state of the suite
(202 tests, 2026-12-04) also passed on seed 7 (`CHABAGAN_FIXTURES=<dir> python -m pytest -q tests`); the seed 7
run has not been repeated since.
The suite includes the organisers' acceptance cases (`pset_final/tests/acceptance`).

## 2. Failure injection: the eight scenarios

- **Workload:** fixtures A to H, replayed one at a time into a fresh platform (SQLite file, outbox, one worker).
- **Steps:** `scripts/scenarios_demo.py` opens an incident from the fixture and then acts only as an
  operator: confirm the attribution (or, if the platform declined, accept the finding it did state),
  ask for a plan, approve when asked, ask for verification, close. It never names the fault and asserts nothing.
- **Expected:** Section 13 and `pset_final/tests/acceptance/cases-part1.json`.
- **Raw:** `data/scenarios/result-part1.json`, `result-corrected.json` (every history event with its timestamp).
- **Labels:** detection, attribution, plan, guards, approval, queued execution, audit trail: **implemented**.
  The applied change and the recovery it is verified against: **simulated**.

Observed, Part I reading:

| | Scenario | Detected (user-visible) | Excluded | Attribution | What the platform did | Final |
|---|---|---|---|---|---|---|
| A | Connection pool collapsed | SEV-1, 4260/30000, burn 142x | - | `DestinationRule/ledger-service` maxConnections 200 -> 20 (`a41f9c2`) | roll_back refused (`RECENT_HUMAN_CHANGE`); after approval applied by the worker; SLI 85.80% -> 99.98% | RESOLVED, 1.65% of budget |
| B | Canary is failing | SEV-2, no page, 181/25920, burn 7.0x (below 14.4x) | 4080 canary-route | canary subset v41 -> v42 (`c0ffe42`) | fall_back then roll_back, each after approval; neither recovered (99.30% -> 99.25%) | ESCALATED, no rung left |
| C | Mesh is shedding | SEV-2, no page, 105/21000, burn 5.0x (below 14.4x) | 9000 mesh-local-rate-limit | `EnvoyFilter/gateway-local-ratelimit` tokens_per_fill 150 -> 70 (`e19b7d3`) | roll_back refused, then approved and applied; 99.50% -> 99.98% | RESOLVED, 0.06% |
| D | Retries amplified it | SEV-1, 1200/30000, burn 40x | 2400 retried-attempt | declined: no configuration change explains the upstream's errors; the retry policy is named as an amplifier | circuit-break on one route applied without approval (every guard passed); 96.00% -> 96.35%, not recovered | ESCALATED |
| E | One pod crashed | SEV-2, 12/30000, burn 0.4x (no page) | - | declined: no configuration cause; one pod named | quarantine of that pod after approval; 99.96% -> 99.98% | RESOLVED, 0.007% |
| F | A human just changed it | SEV-1, 4260/30000, burn 142x | - | maxConnections 200 -> 20 (`f3e8d21`) | roll_back refused: changed by a named person minutes ago; applied only after approval | RESOLVED, 1.65% |
| G | A self-healing controller fights back | SEV-1, 4260/30000, burn 142x | - | declined in this reading (no supporting log); correlated change `a41f9c2` stated | live roll_back refused: ArgoCD self-heal would undo it within 30 s; nothing applied | ESCALATED, naming the controller |
| H | The remediation fails | SEV-1, 19704/30000, burn 657x | - | maxConnections 20 -> 0 by the platform's own earlier remediation | roll_back after approval; 34.32% -> 85.80%, still failing | ESCALATED, no retry loop |

Corrected reading (Section 17): the same except A and F are attributed to
`http1MaxPendingRequests 1024 -> 10`, and B is SEV-2 (18/25758, burn 0.7x, 4242 excluded), recovers after
fall_back and closes RESOLVED.

Limitations: B and D ending in escalation is what the supplied post-fix telemetry leads to, not a
measured cluster outcome. G's Git path (revert through a pull request) is exercised separately by the
saga tests and by section 6, not by this script. The reviewer step for D, E and G is scripted to accept
the platform's own finding; a human might decide differently.

## 3. Concurrency and replay integrity

- **Expected:** two identical submissions with the same idempotency key produce one effect and two records.
- **Steps:** two platform instances on one SQLite file (as api-1 and api-2 are); both submit the same
  approved action at the same instant (a barrier releases both threads). Two paths: `queued`, the one the
  API uses, after which two workers race for the message; and `inline`, the execution call itself.
- **Observed (implemented; `scripts/scenarios_demo.py`, raw in the same result file):**

| Path | Answers | Effects | Records in the history | Third submission |
|---|---|---|---|---|
| queued | one `queued`, one `duplicate (replayed)` | 1 | `action_queued`, `action_replayed`, `action_executed` | replayed |
| inline | one `applied`, one `duplicate (replayed)` | 1 | `action_executed`, `action_replayed` | replayed |

- **Automated:** `tests/test_replay_integrity.py` repeats each race 5 times and asserts on the history.
- **A defect this found, now fixed:** the effect was already applied once, but the losing submission was
  answered with an error (`INVALID_TRANSITION`) and left no record, and two simultaneous queued
  submissions both recorded `action_queued`. The store now checks the idempotency key before the
  incident status, queueing is guarded by its own key, and a replay record is retried if the incident
  moves while it is being written.
- **Limitation:** threads in one process on one SQLite file. Not shown: two hosts, or a database other than SQLite.

## 4. Reliable processing and deployment (14A)

| Claim | Evidence | Label |
|---|---|---|
| Two API instances behind a load balancer; worker separate; queued work resumes | `deploy/docker-compose.yml`, `scripts/r17_demo.py A`, run 2026-12-05: api-1 killed mid-incident, six reads all answered by api-2 (1.09 s); execution queued with the worker stopped (alert 2 firing, outbox age 45 s); after the worker started the replay was answered `replayed` and the history holds one `action_executed` and one `action_replayed`; api-1 rejoined after restart. `tests/test_part2c.py` | measured |
| Rolling release and rollback through the R5 path | `scripts/release_demo.py`, two runs passed; `deploy/release/README.md` | measured |
| Good release | 384 user requests during the rollout, 0 failed | measured |
| Bad release halted | 23 of 102 requests on v2 failed (22.5% against a 5% gate); second instance never received v2 | measured (the v2 defect is injected and declared in `config/releases.yaml`) |
| Rollback | refused without approval (409), applied once by the worker, replay answered from the record; SLI 88.7% -> 100% | measured |

Limitations: two instances on one host; no connection draining; the gate reads request records held in memory.

## 5. Live observability and performance (14B)

Details and method: `deploy/observability/README.md`.

| Claim | Evidence | Label |
|---|---|---|
| Dashboard panels for every item of 14B | provisioned Grafana dashboard; `tests/test_metrics.py` fails if a panel or rule uses a metric that is not exported | implemented |
| Alert 2 (worker stalled) fires and clears | Prometheus active 13:39:49, cleared 13:40:19 UTC after the worker was killed and restarted | measured |
| Alert 1 (page burn) fires and clears | active 13:40:24, cleared 13:41:04 UTC; burn 142 -> 0.2 | measured (alert); simulated (the recovery) |
| Alert 3 (self-heal revert) fires and clears | active 13:41:09, cleared 13:41:30 UTC | measured (alert follows the platform's record); the controller event comes from fixtures |
| Latency | `GET /incidents`, concurrency 8, 30 s, closed loop, client side, nearest-rank: p50 8.94 ms, p95 19.91 ms, p99 27.72 ms, 780 req/s, 0 errors | measured |

Limitations: read routes only, one incident in the store, loopback, one Python process; no Alertmanager.

## 6. Advanced decisions and network resilience (14C)

Details: `deploy/live/README.md`.

| Claim | Evidence | Label |
|---|---|---|
| Same verdict from live Prometheus, Loki and Tempo as from fixtures | `scripts/live_compare.py`, scenario I: 6 of 1032 compared fields differ, all span counts affected by tail sampling | measured |
| Independent telemetry paths with automatic failover | `scripts/failover_demo.py`: primary -> replica -> archive -> read-only; `tests/test_failover.py` | measured |
| Fail-closed on execution | an action is refused when the store or audit trail cannot be written (`tests/test_r4_r6_incident.py::test_store_failure_fails_closed`) | implemented |
| Bounded amplification | 63 HTTP requests to the telemetry backends for one full analysis; query budget used 39 of 80 | measured |

Limitations: the "independent" paths are containers on one host; scenario I is the one scenario compared end to end on the live stack.

## 7. What is proposed, not built

- A real service mesh or a real GitOps controller: every action on the monitored cluster is simulated.
- Alertmanager routing for the Prometheus alerts.
- Scraping the compose deployment from the observability stack (targets documented, not run).
- Latency of write and analysis routes, and latency at a fixed arrival rate.
