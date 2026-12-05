# ADR-0001: Hexagonal Architecture (Stdlib-Only Core)

- **Status:** Accepted
- **Context:** Incident detection, SLO evaluation, attribution, and safety guardrails must remain deterministic, testable without external services, and decoupled from web frameworks, databases, or LLM SDKs.
- **Decision:** Keep all domain logic in `chabagan/core/` using only the Python standard library and `chabagan.core.*`. Define abstract ports in `chabagan/core/ports.py` and implement all external I/O in `chabagan/adapters/`. Enforce this boundary via AST inspection in `tests/test_architecture.py`.
- **Consequences:** Core logic runs identically in unit tests, CLI (`chabagan/cli.py`), FastAPI (`chabagan/adapters/api/app.py`), and background workers (`chabagan/worker.py`). Runtime adapter swapping (`POST /telemetry/adapters`, `PATCH /config/adapters`) requires zero core changes.
