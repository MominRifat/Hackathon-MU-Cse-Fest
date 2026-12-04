"""Chooses an adapter per query port from configuration (statement Section 19: "swap live").

config/telemetry.yaml (or CHABAGAN_<PORT>_ADAPTER) names the adapter for each port; changing
`metrics: fixture` to `metrics: prometheus` runs the same incident against a live Prometheus with
no code change. Each live backend gets its own circuit breaker (bulkhead): a dead Tempo leaves
Prometheus usable and the analysis labelled degraded.

A port may also name several independent paths, tried in order (statement 14C):
`metrics: [prometheus, prometheus_replica, fixture]` or CHABAGAN_METRICS_ADAPTER=prometheus,fixture.
The paths are wrapped in core.failover.FailoverQuery; "fixture" is then the platform's own telemetry
archive, the last resort that needs no network.
"""
from __future__ import annotations

import json

import os
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any, Optional

import yaml

from chabagan.adapters.fixture.advanced import AdvancedFixtureSource
from chabagan.adapters.live.backends import LokiLogs, PrometheusMetrics, TempoTraces
from chabagan.core.errors import InvalidInput
from chabagan.core.failover import FailoverQuery
from chabagan.core.ports import Clock
from chabagan.core.resilience import CircuitBreaker
from chabagan.core.telemetry import TelemetryPorts

CONFIG = Path(__file__).resolve().parents[2] / "config" / "telemetry.yaml"
CHOICES = {"metrics": ("fixture", "prometheus", "prometheus_replica"), "logs": ("fixture", "loki"),
           "traces": ("fixture", "tempo"), "changes": ("fixture",)}
BACKENDS = ("prometheus", "prometheus_replica", "loki", "tempo")


def _paths(value) -> list[str]:
    """A port's adapters in order of preference: "prometheus", "prometheus,fixture" or a YAML list."""
    items = value if isinstance(value, (list, tuple)) else str(value).split(",")
    return [str(v).strip() for v in items if str(v).strip()]


def load_telemetry_config(path: Optional[Path] = None) -> dict:
    raw = yaml.safe_load((path or CONFIG).read_text(encoding="utf-8")) or {}
    ports = dict(raw.get("ports") or {})
    for port in CHOICES:
        env = os.environ.get(f"CHABAGAN_{port.upper()}_ADAPTER")
        if env:
            ports[port] = env
        paths = _paths(ports.get(port) or "fixture")
        bad = [a for a in paths if a not in CHOICES[port]]
        if bad or len(set(paths)) != len(paths):
            raise ValueError(f"telemetry port {port}: adapters {paths!r} must be distinct, from {CHOICES[port]}")
        ports[port] = paths[0] if len(paths) == 1 else paths
    raw["ports"] = ports
    backends = dict(raw.get("backends") or {})
    for name in BACKENDS:  # CHABAGAN_PROMETHEUS_URL etc. point a port elsewhere
        url = os.environ.get(f"CHABAGAN_{name.upper()}_URL")
        if url:
            backends[name] = url
    raw["backends"] = backends
    return raw


class TelemetrySource:
    def __init__(self, clock: Clock, fixtures: Optional[Path] = None, config: Optional[dict] = None):
        self.config = config or load_telemetry_config()
        self.fixtures = AdvancedFixtureSource(fixtures)
        self.clock = clock
        b = self.config.get("breaker") or {}
        self.breakers = {name: CircuitBreaker(name, clock, int(b.get("failure_threshold", 3)),
                                              float(b.get("reset_seconds", 30)))
                         for name in BACKENDS}

    @property
    def ports(self) -> dict:
        return dict(self.config["ports"])

    def swap(self, port: str, adapter: str) -> None:
        """Switch one port's adapter at run time (the same as editing the config file)."""
        if port not in CHOICES or any(a not in CHOICES[port] for a in _paths(adapter)):
            raise InvalidInput(f"no adapter {adapter!r} for port {port!r}",
                               detail={p: list(c) for p, c in CHOICES.items()})
        paths = _paths(adapter)
        self.config["ports"][port] = paths[0] if len(paths) == 1 else paths

    def list(self) -> list[dict]:
        return self.fixtures.list()

    def load(self, scenario_id: str) -> TelemetryPorts:
        ports = self.fixtures.load(scenario_id)  # the scenario's window, context and change sources
        urls = self.config.get("backends") or {}
        timeout = float(self.config.get("timeout_seconds", 5))
        shift = live_shift(self.config, scenario_id)
        grid = ports.metrics.grid()
        build = {
            "prometheus": lambda: PrometheusMetrics(urls.get("prometheus", "http://localhost:9090"), grid,
                                                    self.breakers["prometheus"], timeout, shift=shift),
            "prometheus_replica": lambda: PrometheusMetrics(urls.get("prometheus_replica", "http://localhost:9092"),
                                                            grid, self.breakers["prometheus_replica"], timeout,
                                                            shift=shift),
            "loki": lambda: LokiLogs(urls.get("loki", "http://localhost:3100"), self.breakers["loki"], timeout,
                                     shift=shift),
            "tempo": lambda: TempoTraces(urls.get("tempo", "http://localhost:3200"), self.breakers["tempo"],
                                         timeout, shift=shift),
        }
        for port in ("metrics", "logs", "traces"):
            paths = _paths(self.config["ports"][port])
            adapters = [(a, getattr(ports, port) if a == "fixture" else build[a]()) for a in paths]
            chosen = adapters[0][1] if len(adapters) == 1 else FailoverQuery(port, adapters, self.clock.now)
            ports = replace(ports, **{port: chosen})
        return ports

    def status(self) -> dict[str, Any]:
        return {"ports": self.ports, "backends": self.config.get("backends") or {},
                "breakers": {k: v.record() for k, v in self.breakers.items()}}


def live_shift(config: dict, scenario_id: str) -> timedelta:
    """The replay offset of a scenario loaded into the live stack by scripts/live_load.py (0 if none)."""
    path = Path(config.get("live_shift_file") or "data/live/shift.json")
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[2] / path
    try:
        return timedelta(seconds=float(json.loads(path.read_text(encoding="utf-8")).get(scenario_id, 0)))
    except (OSError, ValueError):
        return timedelta(0)
