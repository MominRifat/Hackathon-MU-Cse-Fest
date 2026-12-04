# API examples

Request bodies from statement Section 12, for the suggested API in [`docs/API.md`](../../docs/API.md).

| File | Shows |
|---|---|
| `attribution-success.json` | A confirmed attribution naming object, field, old and new value, change event and ruled-out alternatives |
| `action-refused.json` | A rollback refused: missing approval and a recent human change |
| `error-body.json` | The error body shape |

Replaying `action-refused.json` with the same `idempotency_key` after approval must apply the side effect once and record the replay (`action_replayed`).
