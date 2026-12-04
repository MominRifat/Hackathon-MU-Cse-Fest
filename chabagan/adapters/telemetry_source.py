"""Chooses an adapter per query port from configuration (statement Section 19: "swap live").

config/telemetry.yaml (or CHABAGAN_<PORT>_ADAPTER) names the adapter for each port; changing
`metrics: fixture` to `metrics: prometheus` runs the same incident against a live Prometheus with
no code change. Each live backend gets its own circuit breaker (bulkhead): a dead Tempo leaves
Prometheus usable and the analysis labelled degraded.
"""
from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path
from typing import Any, Optional

import yaml

from chabagan.adapters.fixture.advanced import AdvancedFixtureSource
from chabagan.adapters.live.backends import LokiLogs, PrometheusMetrics, TempoTraces
from chabagan.core.errors import InvalidInput
from chabagan.core.ports import Clock
from chabagan.core.resilience import CircuitBreaker
from chabagan.core.telemetry import TelemetryPorts

CONFIG = Path(__file__).resolve().parents[2] / "config" / "telemetry.yaml"
CHOICES = {"metrics": ("fixture", "prometheus"), "logs": ("fixture", "loki"), "traces": ("fixture", "tempo"),
           "changes": ("fixture",)}


def load_telemetry_config(path: Optional[Path] = None) -> dict:
    raw = yaml.safe_load((path or CONFIG).read_text(encoding="utf-8")) or {}
    ports = dict(raw.get("ports") or {})
    for port in CHOICES:
        env = os.environ.get(f"CHABAGAN_{port.upper()}_ADAPTER")
        if env:
            ports[port] = env
        ports.setdefault(port, "fixture")
        if ports[port] not in CHOICES[port]:
            raise ValueError(f"telemetry port {port}: adapter {ports[port]!r} is not one of {CHOICES[port]}")
    raw["ports"] = ports
    return raw


class TelemetrySource:
    def __init__(self, clock: Clock, fixtures: Optional[Path] = None, config: Optional[dict] = None):
        self.config = config or load_telemetry_config()
        self.fixtures = AdvancedFixtureSource(fixtures)
        self.clock = clock
        b = self.config.get("breaker") or {}
        self.breakers = {name: CircuitBreaker(name, clock, int(b.get("failure_threshold", 3)),
                                              float(b.get("reset_seconds", 30)))
                         for name in ("prometheus", "loki", "tempo")}

    @property
    def ports(self) -> dict:
        return dict(self.config["ports"])

    def swap(self, port: str, adapter: str) -> None:
        """Switch one port's adapter at run time (the same as editing the config file)."""
        if port not in CHOICES or adapter not in CHOICES[port]:
            raise InvalidInput(f"no adapter {adapter!r} for port {port!r}",
                               detail={p: list(c) for p, c in CHOICES.items()})
        self.config["ports"][port] = adapter

    def list(self) -> list[dict]:
        return self.fixtures.list()

    def load(self, scenario_id: str) -> TelemetryPorts:
        ports = self.fixtures.load(scenario_id)  # the scenario's window, context and change sources
        urls = self.config.get("backends") or {}
        timeout = float(self.config.get("timeout_seconds", 5))
        choice = self.config["ports"]
        if choice["metrics"] == "prometheus":
            ports = replace(ports, metrics=PrometheusMetrics(urls.get("prometheus", "http://localhost:9090"),
                                                             ports.metrics.grid(), self.breakers["prometheus"],
                                                             timeout))
        if choice["logs"] == "loki":
            ports = replace(ports, logs=LokiLogs(urls.get("loki", "http://localhost:3100"), self.breakers["loki"],
                                                 timeout))
        if choice["traces"] == "tempo":
            ports = replace(ports, traces=TempoTraces(urls.get("tempo", "http://localhost:3200"),
                                                      self.breakers["tempo"], timeout))
        return ports

    def status(self) -> dict[str, Any]:
        return {"ports": self.ports, "backends": self.config.get("backends") or {},
                "breakers": {k: v.record() for k, v in self.breakers.items()}}
