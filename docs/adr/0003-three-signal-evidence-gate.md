# ADR-0003: Three-Signal Evidence Gate & Explicit Abstention

- **Status:** Accepted
- **Context:** Guessing a root cause from incomplete or uncorrelated telemetry risks applying a harmful remediation to the wrong service or configuration.
- **Decision:** In `chabagan/core/attribution.py`, require at least one metric series, one log line, and one trace span aligned with the failure mechanism and target service before attributing a change. When any signal is missing or signals conflict, set status to `DECLINED` (`NEEDS_REVIEW`), name what is missing, and escalate to a human operator.
- **Consequences:** Zero false attributions under partial telemetry (`custom_source.py` `omit_logs`/`omit_traces` or fixture gaps), and operators explicitly confirm or override declined attributions.
