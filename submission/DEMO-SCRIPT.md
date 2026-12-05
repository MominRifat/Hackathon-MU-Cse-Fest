# Demo script: 3 minutes, then 2 minutes of questions

Every number below was produced by the platform on the organisers' fixtures.

## Before you walk up (5 minutes)

1. Start the platform and open the console:
   ```bash
   uvicorn chabagan.adapters.api.app:app --port 8000
   ```
   http://localhost:8000, browser at full width, role `sre-oncall` (bottom left).
2. To show the AI step, Ollama must be running with the model present (`ollama list` shows `llama3.2:3b`) and
   `.env` must have `CHABAGAN_REASONER=llm`, `LLM_PROVIDER=ollama`, `LLM_MODEL=llama3.2:3b` before starting. `/health`
   and the chip on the System architecture page show `reasoner: llm` when it is on. With `reasoner: rules` the
   model card says "phrase table", and the statement says a fallback does not demonstrate the AI component.
   Load the model first with `ollama run llama3.2:3b "ok" --keepalive 3h`: on a laptop without a GPU a cold
   model takes longer than the 30-second limit and the first incident falls back. Warm, opening an incident
   takes about 50 seconds, so open scenario A once before walking up and say so while it runs.
3. The inbox should already hold incidents for scenarios B and G (the recorded state has them). If it is empty,
   open one for each with **New incident** and leave them.
4. Optional, needs Docker: `docker compose -f deploy/observability/docker-compose.yml up -d`, then
   `python scripts/observability_demo.py --keep` for the Grafana dashboard at http://localhost:3001/d/chabagan-ops.
5. Keep one terminal ready with `git log -1 --format=%H` for the frozen commit.

## The three minutes

| Time | Do | Say |
|---|---|---|
| 0:00 | Overview page | "A config change took payments to 14.2% errors, and the on-call engineer restarted the wrong service for 22 minutes. This platform decides three things: is the SLO really burning, what exactly broke, and is it safe to act." |
| 0:15 | **New incident** → scenario **A** → open | "The fixture is replayed and the platform detects it. 4,260 of 30,000 user-visible requests failed. Burn rate 142x against a page threshold of 14.4x, long and short window shown together. SEV-1." |
| 0:35 | **Evidence** tab: indicator card | "These are the exclusions: canary, mesh rate limit, retried attempts. Each shows how many requests it removed and what the number would be without it. Computed two ways, from requests and from traces, and they agree." |
| 0:50 | Attribution card | "The cause is not a service. It is `DestinationRule/ledger-service`, field `maxConnections`, 200 to 20, commit `a41f9c2`, with a metric, a log line and a trace span behind it, and what was ruled out. payments-api is the victim, not the cause." |
| 1:10 | **Confirm attribution**, then **Propose plan** | "A human confirms. The plan is a rollback, the least invasive step that removes the cause. It is held: the change was made by a named person minutes ago, so the platform will not revert it by itself." |
| 1:30 | Approve | "I approve as the on-call engineer. Execution is not done in the request. It goes to an outbox and a separate worker applies it once." |
| 1:45 | Wait for VERIFYING, then **Verify**, then **Close** | "Applied is not recovered. Verification measures the indicator again: 85.8% to 99.98%. Only then can a human close it. The incident cost 1.65% of the 30-day budget, and that is on the record." |
| 2:05 | **Agent and audit** tab | "Every step is an event: detected, attributed, refused, approved, executed, replayed, verified, resolved. The incident is the replay of these events, so nothing can be edited afterwards." |
| 2:15 | Inbox → the scenario **B** incident | "Same 14.2% on the dashboard, but it is a canary. User-visible errors are 0.7%, burn 7x, below 14.4x. No page, SEV-2." |
| 2:28 | Inbox → the scenario **G** incident | "Here the platform refuses. A GitOps controller with self-heal owns the object and would undo a direct fix in 30 seconds. It escalates and names the controller. The fix goes through a pull request instead." |
| 2:42 | **System architecture** → **Play the incident path** | "Hexagonal: the core imports only the standard library, a test fails the build if that changes. The model can only make the platform more careful. Eight guards and the kill switch are code outside the model." |
| 2:55 | Stop | "R1 to R17, scenarios A to R, 468 tests, CI green. Thank you." |

If something breaks on stage: open an incident that is already RESOLVED in the inbox and narrate from its
**Agent and audit** tab. The history is the same evidence.

## If there is a spare minute, in this order

1. **Replay:** submit the same action twice (second answer is `replayed: true`, history shows `action_replayed`).
2. **Kill switch** (top bar): every incident drops to observe-only; an approval is refused while it is on.
3. **SLO and budget:** change the objective from 99.9% to 99% with a reason; burn and tiers recompute on the
   same stored data with no restart.
4. **Analysis** page, scenario **Q**: the injected instruction in the commit message is flagged and ignored,
   and the real cause is still attributed.

## Questions you should expect

| Question | Answer |
|---|---|
| Which model, and what does it do? | `llama3.2:3b`, an open-weight model running locally under Ollama: no paid service, and nothing leaves the laptop. It reads proxy log lines into a mesh failure mode, reads the diff and commit message for intent, names caller and callee, and writes the operator narrative. Input and output are in `README.md`, "Where the language model is used". |
| Where do rules decide instead of the model? | The indicator, the burn ladder, the three-signal attribution gate, all eight safety guards, approval, and the lifecycle. The model's reply is validated (JSON shape, known services, existing evidence ids, no probability figures) and can only send an incident to review. |
| One limitation of the model you observed? | On scenario A it named the right cause but wrote the old pool size as 100; the recorded change says 200. The reply checks catch unknown services and evidence ids, not a wrong number in free text. So the narrative is display only: attribution, guards and approval never read it. It is also slow without a GPU, about 50 seconds per incident.. |
| What if the model is down? | The circuit breaker opens, the phrase table answers, and the incident page and `/health` say so. The observations are kept. |
| What is simulated? | The monitored cluster, its GitOps controller and the recovery after a fix. The platform itself (API instances, worker, store, releases, Prometheus, Grafana) is real. Every result in `docs/EVIDENCE.md` is labelled measured, implemented, simulated or proposed. |
| How do you avoid applying an action twice? | An idempotency key scoped to the incident, checked before the incident's status, stored with the state change in one transaction. Shown with two instances and two workers racing (`tests/test_replay_integrity.py`). |
| Is anything hard-coded to the fixtures? | No. The suite was also run on fixtures regenerated with another seed (seed 7, on 2026-12-04, when it had 202 tests), and an operator can open an incident from their own numbers (**New incident** → **Use your own data**). |
| Scenario J says "nothing is failing"? | In this fixture the pool cut from three hours ago has not started rejecting requests (no overflow counters, no 503 UO). The platform names it as a latent risk by mechanism and rules out the recent commit explicitly. |
| How are roles handled? | Demo mode: the caller states actor and role, as the statement allows. With `CHABAGAN_OPERATOR_TOKENS` set, every request needs a bearer token and the role comes from the token. |
| What is not done? | See "Limits" in `README.md` and section 7 of `docs/EVIDENCE.md`: no real mesh, no Alertmanager routing, latency measured on read routes only. |
| Who did what? | Momin Rifat and Kamrul Hasan Siam: code, model integration and logic implementation. Montasim Kabir Mahin: main architecture design, logic, and finding the test cases. |
