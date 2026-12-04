"""ScenarioSource over the fixture files (Part I telemetry)."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Optional

from chabagan.adapters.fixture.loader import list_scenarios, load_scenario
from chabagan.core.analysis import ScenarioBundle
from chabagan.core.errors import NotFound


class FixtureScenarioSource:
    def __init__(self, corrected: bool = False, base: Optional[Path] = None):
        self.corrected = corrected
        self.base = base

    def load(self, scenario_id: str) -> ScenarioBundle:
        try:
            sc = load_scenario(scenario_id, corrected=self.corrected, base=self.base)
        except (FileNotFoundError, KeyError, LookupError) as exc:
            raise NotFound(f"scenario {scenario_id} was not found",
                           detail="list the available scenarios; no other scenario is substituted") from exc
        return ScenarioBundle(sc.id, sc.title, sc.telemetry, sc.evidence, sc.scenario_context, sc.reading)

    def list(self) -> list[Mapping[str, Any]]:
        return list_scenarios(corrected=self.corrected, base=self.base)
