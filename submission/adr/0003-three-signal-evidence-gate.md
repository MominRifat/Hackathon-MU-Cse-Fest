# ADR-0003: Three-Signal Evidence Gate & Explicit Abstention

- **Status:** Accepted
- **Context:** Guessing a root cause from incomplete or uncorrelated telemetry risks applying a harmful remediation to the wrong service or configuration.
- **Decision:** In `chabagan/core/attribution.py`, require at least one metric series, one log line, and one trace span aligned with the failure mechanism and target service before attributing a change. When any signal is missing or signals conflict, the attribution is `declined`, the incident goes to `NEEDS_REVIEW`, what is missing is named, and a human decides. A change that only coincides in time is reported as "correlated with", not as the cause.
- **Consequences:** With partial telemetry (`custom_source.py` `omit_logs`/`omit_traces`, or a fixture gap such as scenario G's missing log line) the platform abstains instead of naming the nearest service, and an operator confirms or supplies the cause. The cost is that a true cause with one signal missing also waits for a human.
