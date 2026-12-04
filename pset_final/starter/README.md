# Starter kit

Everything here is a starting point. None of it solves a requirement.

| File | Purpose |
|---|---|
| `load_fixture.py` | Loads a scenario and expands the compact rows into named-field records (Appendix A.2). |
| `demo.py` | A tiny demo of the final workflow's shape (Observe → Attribute → Decide) on one scenario: `python starter/demo.py A`. Naive rules only; not a solution. |
| `config/agent.example.yaml` | Autonomy levels, tool allowlist, budgets and approval timeouts for the bounded agent (R15, R16). Your code must enforce them. |
| `config/slo.example.yaml` | A configuration template for objectives, exclusions, the burn-rate ladder and safety rules. R1 requires these to live in configuration. |

Your first hour, per Section 4.6 of the statement:

1. `python starter/load_fixture.py A` and read one request, one metric series, one log line and one span.
2. Put the requests in a table (or your database).
3. Compute the indicator with the three exclusions, and the value without each one.
4. Compute the burn rate over a long and a short window, from configuration.

Use any language or framework. Python is used here only because the statement's examples are in Python.
