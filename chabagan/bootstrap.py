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
from chabagan.adapters.policy_yaml import load_policy, load_service_settings
from chabagan.adapters.reasoning.rules import RulesLogInterpreter
from chabagan.adapters.remediation_sim import SimulatedClusterFactory
from chabagan.adapters.store_sqlite import SqliteEventStore
from chabagan.core.incident import IncidentService
from chabagan.core.ports import Clock

ROOT = Path(__file__).resolve().parents[1]


@dataclass
class Platform:
    service: IncidentService
    scenarios: FixtureScenarioSource
    store: SqliteEventStore
    reading: str
    db_path: str


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def build(db_path: Optional[str] = None, corrected: Optional[bool] = None, fixtures: Optional[Path] = None,
          clock: Optional[Clock] = None, service_name: str = "payments-api") -> Platform:
    db = db_path or os.environ.get("CHABAGAN_DB") or str(ROOT / "data" / "platform.db")
    corrected = _flag("CHABAGAN_CORRECTED") if corrected is None else corrected
    base = fixtures or (Path(os.environ["CHABAGAN_FIXTURES"]) if os.environ.get("CHABAGAN_FIXTURES") else None)
    slo = load_slo(service_name)
    store = SqliteEventStore(db)
    scenarios = FixtureScenarioSource(corrected=corrected, base=base)
    policy = load_policy(kill_switch=True if _flag("CHABAGAN_KILL_SWITCH") else None)
    service = IncidentService(store, scenarios, SimulatedClusterFactory(slo), clock or SystemClock(), slo, policy,
                              RulesLogInterpreter(), load_service_settings())
    return Platform(service, scenarios, store, "corrected" if corrected else "part1", db)
