# CHA-BAGAN OPS AI

SLO-driven incident response with guardrails, built for **MU CSE Fest Hackathon 2026**.

The platform reads the telemetry of a payments service, works out whether the service level objective
is at risk, names the configuration change that caused it (or declines to, and says why), proposes a
remediation, and applies it only inside limits that are enforced outside the model. Every decision is
an event in an append-only history, so any incident can be replayed and audited.

Team: Momin Rifat, Kamrul Hasan Siam, Montasim Kabir Mahin

## Run it

Python 3.12. No Docker, model or API key is needed: with no environment variables set the platform
runs on the supplied fixtures, the rules reasoner, an in-process worker and a local SQLite file.

```bash
git clone https://github.com/MominRifat/Hackathon-MU-Cse-Fest.git
cd Hackathon-MU-Cse-Fest
pip install -r requirements.txt
uvicorn chabagan.adapters.api.app:app --port 8000
```

Open http://localhost:8000 for the operator console and http://localhost:8000/docs for the API.

In the console: pick a scenario (A to H), press **Open incident**, and follow the "Next" banner on the
incident: confirm the attribution, plan, approve, execute, verify, close. The actor and role at the top
right decide what you are allowed to do.

**Your own data.** An incident does not have to come from a shipped scenario. **Use your own data** on the
overview (or **New incident**) takes either a few stated facts (requests, failures, how the failures looked at
the proxy, the change that went out) or a full telemetry document in the fixture shape. It is stored as
`CUSTOM-<n>` and goes through the same indicator, attribution, safety chain and verification as A to H.
Over the API: `POST /scenarios/custom` with `summary` or `data`, then `POST /incidents {"scenario": "CUSTOM-001"}`;
`GET /scenarios/custom/template` returns a small document to edit. For a summary the platform writes the
records from the stated facts only, and marks the document `"source": "operator-input"`. Recovery after a
remediation is still simulated, as for the fixtures (see Limits).

**SLO and budget.** The page of that name shows the objective, exclusion rules and long-window assumption in
use, and lets a named human change them with a reason (`POST /slo`). The change is one audited event in the
shared store: nothing restarts, nothing is re-ingested, and the same stored telemetry is evaluated again on
every instance (`GET /slo/evaluate?scenario=A`, `GET /slo/budget`). What an incident recorded at detection
stays as history. The burn-ladder thresholds are fixed by the statement and are not editable.

Command line view of the indicator for one scenario:

```bash
python -m chabagan.cli A
python -m chabagan.cli B --corrected
```

Optional settings are listed in [.env.example](.env.example). `.env` is never committed.

**The recorded state.** `seed/data.zip` holds the state from our own runs: the store (incidents, decisions,
idempotency records, outbox), the operator-entered scenarios, the saga repository, notifications and the raw
result files of the demonstrations. A clone has no `data/` folder, so on its first start the platform unpacks the
archive into `data/` and opens with the same incidents we have. After that `data/` is yours and is never
overwritten. `CHABAGAN_SEED=0` starts empty instead; `python scripts/make_seed.py` packs the current `data/` again.

**Reset and seed the demo data.** Everything the platform records lives under `data/` (the store
`data/platform.db`, operator-supplied scenarios, local Git repositories for sagas, notifications). The eight
baseline scenarios are fixtures in `pset_final/fixtures` and are always available; they are not stored.

```bash
# reset to our recorded runs: stop the server, remove data/, start again (seed/data.zip is unpacked)
rm -rf data
uvicorn chabagan.adapters.api.app:app --port 8000

# reset to an empty store instead
rm -rf data
CHABAGAN_SEED=0 uvicorn chabagan.adapters.api.app:app --port 8000

# seed an empty store: open one incident for each baseline scenario A to H
for s in A B C D E F G H; do
  curl -s -X POST localhost:8000/incidents -H 'content-type: application/json' -d "{\"scenario\": \"$s\"}" > /dev/null
done
```

SLO settings changed from the console are part of the store. `POST /slo` with
`{"actor": "...", "role": "sre-oncall", "reason": "...", "reset": true}` returns them to `config/slo.yaml`
without removing anything. Demo roles: `sre-oncall` and `incident-commander` may confirm, approve and close;
`service-owner` and the platform's own actor may not.

**Identity.** With nothing configured the console and API are in demo mode: the actor and role are whatever
the caller states, and are not verified (the statement asks for role switching, not identity management).
`CHABAGAN_DEMO_LOCAL_ONLY=1` narrows demo mode to callers on the same machine. To bind roles to credentials, set
`CHABAGAN_OPERATOR_TOKENS`
(format in `.env.example`). Every request then needs `Authorization: Bearer <token>`, reads included; the
role comes from the token, and a body that claims a different actor or role is refused with 403. The
console shows a token field in that mode.

## Check it

```bash
pip install -r requirements-dev.txt
python -m ruff check .
python -m pytest -q            # about 5 minutes
```

The same two commands run in CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)).

| Demonstration | Command | Needs |
|---|---|---|
| All eight scenarios, both readings | `python scripts/scenarios_demo.py` | nothing |
| Rolling release and rollback of this application (14A) | `python scripts/release_demo.py` | nothing, about 3 minutes |
| Dashboard and three alerts in Prometheus (14B) | `docker compose -f deploy/observability/docker-compose.yml up -d` then `python scripts/observability_demo.py --keep` | Docker |
| Latency of the API (14B) | `python scripts/latency_bench.py --base http://127.0.0.1:8001 --concurrency 8 --duration 30` | a running instance |
| Telemetry path failover (14C) | `python scripts/live_load.py I` then `python scripts/failover_demo.py I` | Docker, the live stack in `deploy/live` |
| Two instances behind a proxy, one killed (R17) | `docker compose -f deploy/docker-compose.yml up -d --build` then `python scripts/r17_demo.py A` | Docker |

What was run, on what, what was observed, and what each result does not show is in
[docs/EVIDENCE.md](docs/EVIDENCE.md). Every result there is labelled **measured**, **implemented**,
**simulated** or **proposed**. The monitored payments cluster does not exist as a real cluster in this
project: its telemetry is the supplied fixtures and a fix is applied to a model of it, so every
verification of a monitored-service fix is simulated and recorded as such. The platform itself (API
instances, worker, store, releases, Prometheus, Grafana) is real.

## How it is built

```mermaid
flowchart LR
  op([On-call engineer<br/>incident commander]) -->|console, REST| api
  subgraph platform [CHA-BAGAN OPS AI]
    api[API instances<br/>FastAPI] --> core
    worker[Worker<br/>outbox, leases] --> core
    core[[Core<br/>indicator, attribution, blast radius,<br/>planner, guardrails, incident lifecycle]]
    core --> store[(Event store<br/>SQLite, WAL)]
  end
  core -->|Telemetry port| tel[Prometheus, Loki, Tempo<br/>or fixtures]
  core -->|Remediation port| git[GitOps repository<br/>pull request]
  core -->|Notifier port| hook[Webhook]
  core -.->|Reasoner port, optional| llm[Language model]
  prom[Prometheus and Grafana] -->|scrape /metrics| api
```

- **Hexagonal.** `chabagan/core` imports only the standard library and itself; a test
  (`tests/test_architecture.py`) fails the build if that changes. Everything that touches the outside
  world is an adapter behind a port in `chabagan/core/ports.py`.
- **Event sourced.** An incident is the fold of its events. Nothing is updated in place, which is what
  makes replay and audit possible.
- **Guardrails outside the model.** The model, when one is configured, only proposes. Autonomy level,
  blast-radius limits, role-based approval, approval expiry and the kill switch are plain code and
  configuration (`config/agent.yaml`, `config/platform.yaml`) evaluated after the proposal.
- **One effect per action.** Each action has an idempotency key scoped to its incident; a duplicate
  submission through another instance is answered with the original outcome and recorded as a replay.
- **Transactional outbox.** State change and outgoing work are written in one transaction; workers
  take leases, so a crashed worker's message is picked up by another.
- **Changes go through Git.** A remediation is a pull request against the GitOps repository rather
  than a direct write to the cluster, so the platform does not fight the GitOps controller.
- **Honest about missing telemetry.** Telemetry paths fail over automatically; when all fail the
  platform goes read-only instead of acting on stale data.

## Where the language model is used (statement Section 7)

Set `CHABAGAN_REASONER=llm` and the `LLM_*` values in `.env` (see `.env.example`: a local Ollama model, or
any OpenAI-compatible endpoint). The model then does the four jobs a phrase table cannot:

| Job | Where | What uses it |
|---|---|---|
| Map an unstructured proxy log line to a mesh failure mode | `adapters/reasoning/reader.py` `read()` | The attribution's log signal (`core/attribution.py`) |
| Read the diff, commit message and author: mistake or deliberate mitigation | `core/reading.py` | A change read as deliberate sends the incident to a reviewer |
| Name the failing caller, the constrained callee and the siblings not involved | `core/reading.py` | A different callee than the attribution sends the incident to a reviewer |
| Write the operator narrative with what is still unknown | `core/reading.py` | Incident page, history (`evidence_read`), post-incident review |

The model drives the workflow in one direction only: it can make the platform more careful. Its reply is
checked before use (JSON shape, known services, recorded changes and evidence ids only, no probability
figures); a log line flagged as a possible prompt injection is read with the phrase table instead. It can
never approve or execute, and confirmation, approval and every safety guard apply unchanged. When the model
is unreachable the circuit breaker opens, the phrase table is used, and the incident page and `/health` say
so. `POST /incidents/{id}/reading` asks the model again.

Burn-rate tiers: a tier fires when both windows are over its threshold, and a tier is evaluated only when the
data held covers its short window. The long window may be filled by the stated assumption (`long_window_fill`).
On the 5-minute fixtures this means tier 1 (1 h / 5 min, 14.4x) decides: scenario B at 7x does not page and is
SEV-2, confined to the canary subset.

## Layout

| Path | Contents |
|---|---|
| `chabagan/core` | Domain logic and ports. No third-party imports. |
| `chabagan/adapters` | API and console, SQLite store, fixture and live telemetry, GitOps, notifier, reasoners, release |
| `config` | Objectives, policy, agent limits, telemetry paths, release settings, Prometheus rules |
| `deploy` | Dockerfile, compose with two instances behind nginx, observability stack, release notes |
| `scripts` | Demonstrations and benchmarks listed above |
| `tests` | Unit, contract, architecture, concurrency and API tests |
| `docs/EVIDENCE.md` | Rules of evidence |
| `submission` | What to hand in: demo script, C4 diagrams, architecture decision records, readiness check |
| `seed` | The recorded state a clone starts from (see Run it) |
| `pset_final` | The organisers' statement and fixtures, unmodified |

## Attribution and external dependencies

- **Organiser material.** The problem statement, the baseline and corrected fixtures, the acceptance cases
  and the observability stack under `pset_final/` are the organisers' and are used unmodified.
- **Runtime libraries.** FastAPI, Uvicorn, Pydantic and PyYAML (versions pinned in `requirements.txt`).
  Tests and lint use pytest, httpx and ruff (`requirements-dev.txt`). The console is one static HTML file
  with no front-end framework or CDN.
- **Language model.** Optional and not bundled. We used `llama3.2:3b`, an open-weight model run locally with
  Ollama (`ollama pull llama3.2:3b`), so nothing leaves the machine. Any OpenAI-compatible endpoint works as
  well; both are configured in `.env`. Without it the platform runs on the phrase
  table and says so.
- **Optional services.** Prometheus, Tempo, Loki, Grafana and the OpenTelemetry Collector from the
  organisers' stack, only for the live-telemetry adapters. No paid service is required.
- **AI coding assistants** were used during development for code, tests and review. The team reviewed and
  ran what was committed; the model's role inside the application is described above.

## Limits

- Observed with the model (`llama3.2:3b`, 2026-12-05, scenario A): its narrative named the right cause (the
  `ledger-service` connection pool, change CFG-014) but wrote the old pool size as 100 where the recorded change
  says 200. The checks on the reply catch unknown services, changes and evidence ids, not a wrong figure inside
  free text, so the narrative is shown as the model's reading next to the recorded change and no decision is
  taken from it. On a laptop with no GPU one incident takes about 50 seconds with the model loaded, and a model
  that is not loaded exceeds the 30-second limit, so the first reading falls back to the phrase table.
- The monitored cluster is modelled, as stated above.
- Roles are not verified in the default demo mode: any caller can state any role. Operator tokens (above) close
  that, but they are shared secrets from the environment, not single sign-on.
- An approval request with no `decision` field is an approval (the caller, role and action key are still
  required and checked). A null, empty or unknown decision, and `acknowledged: false`, are refused.
- Docker demonstrations re-run on 2026-12-05: `scripts/r17_demo.py A` (one instance killed mid-incident, the
  worker stopped and started, the action replayed once) and `scripts/observability_demo.py` (three alerts fired
  and cleared). The release, latency and failover demonstrations were last run on 2026-12-04.
