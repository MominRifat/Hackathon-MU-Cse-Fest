"""Build the core SafetyPolicy from config/slo.yaml (safety) and config/agent.yaml (autonomy)."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import yaml

from chabagan.adapters.config_yaml import DEFAULT_PATH as SLO_PATH
from chabagan.adapters.config_yaml import load_raw
from chabagan.core.agent import Budgets
from chabagan.core.incident import ServiceSettings
from chabagan.core.safety import AUTONOMY_LEVELS, SafetyPolicy

AGENT_PATH = SLO_PATH.parent / "agent.yaml"


def load_agent_raw(path: Optional[Path] = None) -> dict:
    with open(path or AGENT_PATH, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path or AGENT_PATH}: expected a mapping")
    return data


def load_policy(slo_path: Optional[Path] = None, agent_path: Optional[Path] = None,
                kill_switch: Optional[bool] = None) -> SafetyPolicy:
    safety = load_raw(slo_path).get("safety") or {}
    autonomy = load_agent_raw(agent_path).get("autonomy") or {}
    per_action = {str(k): str(v) for k, v in (autonomy.get("per_action") or {}).items()}
    for action, level in per_action.items():
        if level not in AUTONOMY_LEVELS:
            raise ValueError(f"autonomy for {action}: {level!r} is not one of {AUTONOMY_LEVELS}")
    default = str(autonomy.get("default", "L1"))
    if default not in AUTONOMY_LEVELS:
        raise ValueError(f"autonomy default {default!r} is not one of {AUTONOMY_LEVELS}")
    return SafetyPolicy(
        human_change_hold_minutes=float(safety.get("human_change_hold_minutes", 30)),
        emergency_pattern=str(safety.get("emergency_pattern", "^EMERGENCY-")),
        bot_author_patterns=tuple(safety.get("bot_author_patterns") or SafetyPolicy.bot_author_patterns),
        autonomy_per_action=per_action,
        default_autonomy=default,
        kill_switch=bool(autonomy.get("kill_switch", False)) if kill_switch is None else kill_switch,
        narrow_blast_radii=tuple(safety.get("narrow_blast_radii") or SafetyPolicy.narrow_blast_radii),
    )


def load_service_settings(agent_path: Optional[Path] = None) -> ServiceSettings:
    raw = load_agent_raw(agent_path)
    approvals = raw.get("approvals") or {}
    verification = raw.get("verification") or {}
    if approvals.get("on_timeout", "escalate") != "escalate":
        raise ValueError("approvals.on_timeout must be 'escalate': the platform never auto-approves")
    roles = tuple(str(r) for r in (approvals.get("approver_roles") or ServiceSettings.human_roles))
    attempts = int(verification.get("max_remediation_attempts", ServiceSettings.max_remediation_attempts))
    if attempts < 1:
        raise ValueError("verification.max_remediation_attempts must be at least 1")
    return ServiceSettings(
        human_roles=roles,
        verification_hold_seconds=float(verification.get("hold_seconds", ServiceSettings.verification_hold_seconds)),
        max_remediation_attempts=attempts,
        approval_timeout_minutes=float(approvals.get("timeout_minutes", ServiceSettings.approval_timeout_minutes)),
    )


def load_agent_settings(agent_path: Optional[Path] = None) -> tuple[Budgets, frozenset[str], str, float]:
    """(budgets, tool allowlist, reasoning adapter name, llm timeout) from config/agent.yaml."""
    raw = load_agent_raw(agent_path)
    b = raw.get("budgets") or {}
    budgets = Budgets(**{k: type(getattr(Budgets, k))(v) for k, v in b.items() if hasattr(Budgets, k)})
    for k in ("max_agent_steps", "max_tool_calls", "max_tokens", "max_identical_plans", "max_actions_per_hour"):
        if getattr(budgets, k) < 1:
            raise ValueError(f"budgets.{k} must be at least 1")
    tools = raw.get("tools") or {}
    allowlist = frozenset(str(t) for group in ("read", "propose", "write") for t in (tools.get(group) or []))
    reasoning = raw.get("reasoning") or {}
    adapter = str(reasoning.get("adapter", "rules"))
    if adapter not in ("rules", "llm", "fault"):
        raise ValueError(f"reasoning.adapter {adapter!r} must be rules, llm or fault")
    timeout = float((reasoning.get("llm") or {}).get("timeout_seconds", 30))
    return budgets, allowlist, adapter, timeout
