# CHA-BAGAN OPS AI — Architecture & C4 Diagrams

This document describes the system context, containers, and architectural boundaries of **CHA-BAGAN OPS AI**, grounded in the repository layout (`chabagan/core`, `chabagan/adapters`, `config/`).

## 1. C4 Context Diagram

```mermaid
flowchart TB
  oncall["On-Call Engineer / Incident Commander\n(Human Operator)"]
  platform["CHA-BAGAN OPS AI\nSLO-driven incident response with deterministic guardrails"]
  tel["Telemetry Backends\n(Prometheus, Loki, Tempo, or Fixtures)"]
  gitops["GitOps Repository\n(Pull Requests & Drift/Self-Heal Events)"]
  llm["Optional Language Model\n(Untrusted Proposal Source)"]
  hook["Outbound Webhook / OTLP Collector\n(Notifications & Tracing)"]

  oncall -->|"Uses console & REST API\n(detect, review, approve, kill switch)"| platform
  platform -->|"Queries metrics, logs, traces, revisions"| tel
  platform -->|"Opens & compensates remediation PRs"| gitops
  platform -.->|"Optional reasoning proposals"| llm
  platform -->|"Sends alerts, notifications & OTLP spans"| hook
```

## 2. C4 Container Diagram

```mermaid
flowchart LR
  ui["Operator Console\n(HTML/JS SPA: index.html)"]
  api["FastAPI Server\n(chabagan/adapters/api/app.py)"]
  worker["Outbox Worker\n(chabagan/worker.py / embedded)"]
  core["Hexagonal Core\n(chabagan/core/* — stdlib only)"]
  db[("SQLite Event Store\n(WAL: history, outbox, heartbeats, idempotency)")]
  adapters["Adapters\n(fixture, custom_source, live, git_pr, reasoning, release)"]

  ui -->|"HTTP + JSON (/incidents, /slo, /platform, /control)"| api
  api --> core
  worker --> core
  core -->|"AuditStore port"| db
  core -->|"Telemetry, GitOps, Notifier, Reasoner ports"| adapters
```

## 3. Hexagonal Dependency Rule

- `chabagan/core/` imports **only** Python's standard library and `chabagan.core.*`.
- External I/O (FastAPI, SQLite, YAML, HTTP, fixtures, LLMs) lives in `chabagan/adapters/` behind ports defined in `chabagan/core/ports.py`.
- `tests/test_architecture.py` enforces this boundary in CI on every commit.

## 4. Architecture Decision Records (ADRs)

The statement asks for five, with one on how remediation avoids fighting the GitOps controller (ADR-0005) and
one on how guardrails are enforced outside the model (ADR-0004). There are six.

| ADR | Decision | File |
|---|---|---|
| ADR-0001 | Hexagonal core isolated to Python stdlib | [0001-hexagonal-architecture.md](adr/0001-hexagonal-architecture.md) |
| ADR-0002 | Append-only event-sourced incident lifecycle | [0002-event-sourced-incident-lifecycle.md](adr/0002-event-sourced-incident-lifecycle.md) |
| ADR-0003 | Three-signal evidence gate & explicit abstention | [0003-three-signal-evidence-gate.md](adr/0003-three-signal-evidence-gate.md) |
| ADR-0004 | Deterministic guardrails & kill switch outside the model | [0004-guardrails-outside-the-model.md](adr/0004-guardrails-outside-the-model.md) |
| ADR-0005 | Remediation through Git, so the platform does not fight the GitOps controller (saga, outbox, leases) | [0005-transactional-outbox-and-gitops-saga.md](adr/0005-transactional-outbox-and-gitops-saga.md) |
| ADR-0006 | Self-observing platform & telemetry failover | [0006-self-observing-platform-and-failover.md](adr/0006-self-observing-platform-and-failover.md) |
