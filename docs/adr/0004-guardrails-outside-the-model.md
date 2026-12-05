# ADR-0004: Deterministic Guardrails & Kill Switch Outside the Model

- **Status:** Accepted
- **Context:** An optional language model reasoner may propose invalid, out-of-scope, or high-blast-radius actions, or prompt-injected text inside logs may attempt to steer it.
- **Decision:** Treat all model outputs as untrusted proposals. Evaluate autonomy levels (`L0`–`L3`), blast-radius limits, role-based approvals, approval expiry, and the global kill switch (`CHABAGAN_KILL_SWITCH` / `POST /control/kill-switch`) in deterministic Python code (`chabagan/core/guardrails.py`, `chabagan/core/safety.py`) configured by `config/agent.yaml` and `config/platform.yaml`.
- **Consequences:** Even when an LLM is enabled, no action can bypass human approval when required, and toggling the top-bar kill switch immediately holds all actions at `L0` (observe only).
