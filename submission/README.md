# Submission pack

Everything a judge or a teammate needs to find, in one place. The application itself is described in the
[main README](../README.md).

## What to submit

The team leader fills in the organisers' form once (link in `pset_final/docs/SUBMISSION.md`). It closes 24 hours
after the official start of the hackathon.

| Field in the form | Value |
|---|---|
| Email | the team leader's |
| Team name | **[fill in]** |
| Team leader email | **[fill in]** |
| Team leader contact number | **[fill in]** |
| Team GitHub repo (public access) | https://github.com/MominRifat/Hackathon-MU-Cse-Fest |

Frozen commit to give the judges: run `git log -1 --format=%H` on the workstation at code freeze.

## The four required deliverables (statement Section 15)

| Deliverable | Where |
|---|---|
| Runnable application with persistent demo data and the baseline scenarios | `uvicorn chabagan.adapters.api.app:app --port 8000`; a clone starts from `seed/data.zip` |
| Dedicated GitHub repository with commits made during the competition | the repository above |
| README: setup, configuration, startup, demo roles, reset and seed, AI approach, dependencies, attribution, limitations | [../README.md](../README.md) |
| On-site demonstration and technical explanation | [DEMO-SCRIPT.md](DEMO-SCRIPT.md) |

## In this folder

| File | What it is | Statement |
|---|---|---|
| [DEMO-SCRIPT.md](DEMO-SCRIPT.md) | The 3-minute demonstration, minute by minute, and the questions to expect | Section 1, Section 15 |
| [architecture.md](architecture.md) | C4 context diagram, C4 container diagram, the dependency rule | Section 19 |
| [adr/](adr/) | Six architecture decision records | Section 19 (five required) |
| [adr/0005](adr/0005-transactional-outbox-and-gitops-saga.md) | How remediation avoids fighting the GitOps controller | Section 19, required ADR |
| [adr/0004](adr/0004-guardrails-outside-the-model.md) | How guardrails are enforced outside the model | Section 19, required ADR |

## Elsewhere in the repository

| What | Where |
|---|---|
| Rules of evidence: what was run, on what, and what each result does not show | [../docs/EVIDENCE.md](../docs/EVIDENCE.md) |
| Validation pack, 200 cases, with the report | [../docs/validation-pack/](../docs/validation-pack/) |
| The same architecture as an animated 3D view | the console, **System architecture** |
| Configuration with placeholder values | [../.env.example](../.env.example), `config/*.yaml` |
| Organisers' statement, fixtures and acceptance cases, unmodified | `pset_final/` |

## Final readiness check (statement Section 15)

| Check | State on 2026-12-05 |
|---|---|
| A teammate can follow the README and start the application | Checked from a fresh clone: it starts and shows the recorded incidents |
| R1 to R6 are visible in the demo and the AI contribution is explainable | Scenario A walks all six; the AI step needs `CHABAGAN_REASONER=llm` on the demo machine |
| The eight baseline scenarios can be reproduced | `python scripts/scenarios_demo.py`; also from **New incident** |
| Incidents, budgets and history survive refresh and restart | SQLite store under `data/`; covered by tests |
| The repository is accessible and the frozen commit is identifiable | Public; give the hash at freeze |
| Every member can explain their contribution | Momin Rifat and Kamrul Hasan Siam: code, model integration and logic implementation. Montasim Kabir Mahin: main architecture design, logic, and finding the test cases. |

Model: `llama3.2:3b`, local, under Ollama; the limitation observed with it is in `README.md` (Limits) and in the
demo script.
