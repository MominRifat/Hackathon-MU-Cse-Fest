# CHA-BAGAN OPS AI

**Agentic AI Incident Commander for a Service Mesh: AI Builders Hackathon 2026 Grand Finale challenge.**

Primary track: **Agentic AI & Autonomous Systems** (domain: FinTech). Build window: 24 hours of development inside the 24-hour event.

Build a bounded AI agent that decides whether an SLO is actually burning, attributes the failure to a specific configuration change, proposes a safe recovery action, and refuses to act when a human or a second controller already owns the outcome, under human control and code-enforced guardrails.

Collect → Observe → Correlate → Attribute → Decide → Remediate → Verify → Learn

**Why the name:** in a Sylhet tea garden (*cha bagan*) the sardar runs the daily work, but the owner makes the big decisions. This challenge asks for the same thing: an AI agent that operates, inside guardrails, under human control.

The company in the challenge, Kolapata Pay Ltd., and every person, service and record in it are hypothetical.

## Start here

1. **Read the statement:** [`statement/CHA-BAGAN-OPS-AI-statement.pdf`](statement/CHA-BAGAN-OPS-AI-statement.pdf) (or the [`.docx`](statement/CHA-BAGAN-OPS-AI-statement.docx)).
   - **Both parts are required.** Part I (Sections 1-16, Appendices A-D) and Part II (Sections 17-21). The complete build is **R1-R17** on scenarios **A-R**.
   - Part II takes precedence where Part I calls R1-R6 the whole build.
2. **Load a fixture:** `python starter/load_fixture.py A`
   - See the workflow's shape: `python starter/demo.py A` (a demo, not a solution)
3. **Follow "Your first hour"** in statement Section 4.6 and the [starter kit](starter/README.md).
4. **Work in your own team repository.** The rules require a dedicated repository with commits made during the event. Copy `fixtures/` (or regenerate it) into your repository; do not open pull requests here.

**Everything is free and runs on your own laptops** (statement Section 1: no organizer-hosted service, simulator or paid API is required): a local open-weight model or a provider's free tier, Docker, and open-source tools only. No paid service, cloud account or real cluster is needed. Python 3.10+ runs everything in `tools/` and `starter/` with the standard library only.

## Repository layout

| Path | What it is |
|---|---|
| `statement/` | The final problem statement: `.docx` and a rendered `.pdf` |
| `fixtures/scenario-A…H.compact.json` | Part I fixtures in the shipped compact form (Appendix A.2); counts match Appendix A.3 |
| `fixtures/corrected/` | A-H on the corrected readings of Section 17 (Part II uses these) |
| `fixtures/advanced/scenario-I…Q.json` | Part II scenarios: 72 h of 1-minute counters, OTLP traces and logs, change events from all four sources |
| `fixtures/advanced/variants/` | HTTP/2, ambient waypoint, missing stats, partial and full outlier ejection, latency queueing, three GitOps hazards, authorship ambiguity |
| `fixtures/agentic/llm-faults.json` | Scenario R: faulty model outputs for your Reasoning fault adapter |
| `tools/make_fixtures.py` | Generator for all fixtures; deterministic per `--seed` |
| `tools/check_fixtures.py` | Checks every fixture against the statement |
| `tools/replay_otlp.py` | Sends a scenario's or variant's traces and logs to an OpenTelemetry Collector (`--split` for the R7 fault) |
| `tools/counters_to_openmetrics.py` | Converts 72 h counters to OpenMetrics for Prometheus backfill |
| `starter/` | Fixture loader and configuration templates for SLOs (`slo.example.yaml`) and the agent (`agent.example.yaml`). A starting point, not a solution |
| `stack/` | Free telemetry stack: Collector, Prometheus, Loki, Tempo, Grafana ([README](stack/README.md)) |
| `stack/faults/` | R7 pipeline faults: second Collector replica, Collector outage script |
| `stack/lb/` | R17 template: nginx in front of two platform API instances |
| `diagrams/` | Editable Excalidraw sources and the render pipeline for Figures 8-11 ([README](diagrams/README.md)) |
| `docs/FIXTURE_FORMAT.md` | Field-by-field description of every fixture |
| `docs/API.md` | Suggested API for your platform, error handling, and model access (no organiser API is provided) |
| `docs/SUBMISSION.md` | How to submit (team submission form) |
| `examples/api/` | Worked request bodies from statement Section 12 |
| `tests/` | Acceptance test cases for A-H (with corrected values) and I-R, and a checker |
| `.env.example` | Placeholder settings for a model provider; copy to `.env`, never commit it |

## Requirements and the data for each

| Requirement | Data and tools in this repository |
|---|---|
| R1-R6 (Part I) | `fixtures/scenario-A…H` and `fixtures/corrected/` |
| R7 Collect | `advanced/*.json` → `tools/replay_otlp.py`; faults in `stack/faults/` |
| R8 Observe | 72 h counters (tiers, reset, gap, latency buckets, merchant `M-1007`, `/v1/payments/payout`); `variants/latency-queueing.json` |
| R9 Correlate | OTLP traces and logs (trace IDs, mixed attribute names, a label mismatch, orphan CLIENT spans); the stack for LogQL and TraceQL |
| R10 Attribute | `response_flags` × `reporter` counters; variants; change events from git, gitops, k8s_audit, feature_flag |
| R11 Remediate | `variants/gitops-revert-conflict`, `gitops-sync-window`, `gitops-flux-slow`; scenario M |
| R12 Verify | Scenario M (cause removed, symptom persists) |
| R13, R14 | Your platform's own telemetry; calibration on A-H (answers are in the statement) and I-Q |
| R15 Agent and human in the loop | Any scenario; `starter/config/agent.example.yaml` (autonomy levels, approvals, kill switch) |
| R16 Guardrails | Scenario Q (`advanced/scenario-Q.json`, prompt injection) and R (`agentic/llm-faults.json`) |
| R17 Load balancer | `stack/lb/nginx.conf` template |

Where Section 17 corrects a Part I number, the Part I fixture keeps the original value and adds an `errata` note; `fixtures/corrected/` holds the corrected version.

Judges may run `tools/make_fixtures.py` with another seed and rename identifiers. **Do not hard-code outcomes for record IDs.**

## Not in this repository

- **A reference solution.** It is kept separate from the student material.
- **Ground truth for calibration scoring.** It is held by the organisers. Because the generator is public, judges should use a fresh `--seed`.
- **The official hackathon rulebook.** Section 15 of the statement gives the deliverables and submission procedure; the organisers' rulebook governs conduct and evaluation.

## Verifying the repository

```bash
python tools/check_fixtures.py                              # every check should PASS
python tests/check_cases.py                                 # test cases agree with the fixtures
python tools/make_fixtures.py --out /tmp/regen && diff -r fixtures /tmp/regen   # reproducible
```

The same checks run in CI on every push (`.github/workflows/fixtures.yml`).
