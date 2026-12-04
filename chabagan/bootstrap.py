"""Composition root: the only place adapters are wired to the core.

Environment (no secrets here; model keys stay in .env for the LLM adapter):
    CHABAGAN_DB         SQLite file (default data/platform.db; ":memory:" for throwaway runs)
    CHABAGAN_CORRECTED  "1" to use fixtures/corrected (Section 17 reading)
    CHABAGAN_FIXTURES   a regenerated fixture directory (another --seed)
    CHABAGAN_KILL_SWITCH "1" drops every action to L0
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from chabagan.adapters.clock import SystemClock
from chabagan.adapters.config_yaml import load_slo
from chabagan.adapters.fixture.source import FixtureScenarioSource
from chabagan.adapters.policy_yaml import load_agent_settings, load_policy, load_service_settings
from chabagan.adapters.reasoning.agent_rules import RulesReasoner
from chabagan.adapters.reasoning.fault import FaultReasoner
from chabagan.adapters.reasoning.llm import LLMReasoner
from chabagan.core.agent import Agent
from chabagan.adapters.reasoning.rules import RulesLogInterpreter
from chabagan.adapters.remediation_sim import SimulatedClusterFactory
from chabagan.adapters.store_sqlite import SqliteEventStore
from chabagan.core.incident import IncidentService
from chabagan.core.ports import Clock

ROOT = Path(__file__).resolve().parents[1]


def load_dotenv(path: Path = ROOT / ".env") -> None:
    """Read KEY=VALUE lines from .env into the environment (existing variables win). No secrets in code."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip() if not line.strip().startswith("#") else ""
        if "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass
class Platform:
    service: IncidentService
    scenarios: FixtureScenarioSource
    store: SqliteEventStore
    reading: str
    db_path: str
    clock: Clock
    reasoner_name: str = "rules"
    llm_timeout: float = 30

    def reasoner(self, name: Optional[str] = None):
        name = name or self.reasoner_name
        if name == "fault":
            return FaultReasoner()
        if name == "llm":
            return LLMReasoner(timeout=self.llm_timeout)
        if name == "rules":
            return RulesReasoner()
        raise ValueError(f"unknown reasoner {name!r}")

    def agent(self, reasoner: Optional[str] = None) -> Agent:
        budgets, allowlist, _, _ = load_agent_settings()
        return Agent(self.service, self.reasoner(reasoner), self.clock, budgets, allowlist)


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def build(db_path: Optional[str] = None, corrected: Optional[bool] = None, fixtures: Optional[Path] = None,
          clock: Optional[Clock] = None, service_name: str = "payments-api") -> Platform:
    load_dotenv()
    db = db_path or os.environ.get("CHABAGAN_DB") or str(ROOT / "data" / "platform.db")
    corrected = _flag("CHABAGAN_CORRECTED") if corrected is None else corrected
    base = fixtures or (Path(os.environ["CHABAGAN_FIXTURES"]) if os.environ.get("CHABAGAN_FIXTURES") else None)
    slo = load_slo(service_name)
    store = SqliteEventStore(db)
    scenarios = FixtureScenarioSource(corrected=corrected, base=base)
    policy = load_policy(kill_switch=True if _flag("CHABAGAN_KILL_SWITCH") else None)
    clock = clock or SystemClock()
    service = IncidentService(store, scenarios, SimulatedClusterFactory(slo), clock, slo, policy,
                              RulesLogInterpreter(), load_service_settings())
    _, _, adapter, timeout = load_agent_settings()
    return Platform(service, scenarios, store, "corrected" if corrected else "part1", db, clock,
                    os.environ.get("CHABAGAN_REASONER") or adapter, timeout)
