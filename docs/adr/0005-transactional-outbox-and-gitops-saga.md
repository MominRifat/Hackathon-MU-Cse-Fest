# ADR-0005: Transactional Outbox, Worker Leases & GitOps Sagas

- **Status:** Accepted
- **Context:** Remediations must survive worker crashes without duplicate execution, and changes to production mesh configuration must go through Git rather than mutating cluster state directly.
- **Decision:** Write state transitions and outbound work items in one SQLite transaction (`outbox` table in `store_sqlite.py`). Workers (`chabagan/core/worker.py`) acquire time-bounded leases so crashed work is reclaimed safely. Remediations open GitOps pull requests via `chabagan/core/gitsaga.py` with compensating actions for rollback.
- **Consequences:** At-most-once action side effects via idempotency keys, clean recovery after worker restarts, and full Git audit trail for every remediation.
