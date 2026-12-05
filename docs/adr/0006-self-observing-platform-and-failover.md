# ADR-0006: Self-Observing Platform & Telemetry Failover

- **Status:** Accepted
- **Context:** The incident platform itself must remain observable and honest even when the monitored service or primary telemetry backends fail.
- **Decision:** Instrument HTTP latency/errors, pipeline spans, worker/API heartbeats (`heartbeats` table), and outbox depth in `chabagan/core/selfobs.py` and expose them via `GET /platform` and `/metrics`. Fail over telemetry ports automatically (`chabagan/core/failover.py`, `config/telemetry.yaml`) and drop to read-only when all paths fail.
- **Consequences:** Operators can monitor platform health in real time (`#/platform`, 5s polling) and never act on stale telemetry.
