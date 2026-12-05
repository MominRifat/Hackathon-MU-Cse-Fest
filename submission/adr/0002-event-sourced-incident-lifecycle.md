# ADR-0002: Append-Only Event-Sourced Incident Lifecycle

- **Status:** Accepted
- **Context:** Incident response requires full auditability, replayability across restarts, and safe concurrent execution across multiple API instances and workers.
- **Decision:** Store every state transition, SLO override, attribution decision, approval, and action outcome as an immutable event in SQLite (`history` table in `chabagan/adapters/store_sqlite.py` with WAL mode). Fold events deterministically in `chabagan/core/lifecycle.py` and enforce idempotency keys (`idempotency` table) per action.
- **Consequences:** Any incident can be replayed and audited (`GET /history/{entity_id}`), duplicate submissions return the original outcome without re-executing, and live SLO setting changes (`POST /slo`) never mutate historical incident records.
