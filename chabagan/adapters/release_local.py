"""The platform's own deployment as local processes (Deployer and OwnTelemetry ports, statement 14A).

Each API instance is a uvicorn process on its own port. Which process serves which instance, and at
which version, is kept in a small state file, so the worker (which rolls instances forward and, through
R5, back) and the script that started them agree. A Kubernetes Deployment or a compose service would be
another adapter of the same port; nothing in the core knows which one is in use.

`set_version` is what a rolling update does to one replica: stop it, start the new version, and return
only when /ready answers and /health reports the version asked for.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Optional

import yaml

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "config" / "releases.yaml"


def load_manifest(path: Path = MANIFEST) -> dict:
    raw = (yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}) or {}
    raw.setdefault("versions", {})
    return raw


def fault_for(version: str, manifest: Optional[dict] = None) -> Optional[dict]:
    """The declared (injected) defect of a version, if it has one."""
    v = (manifest or load_manifest()).get("versions", {}).get(version) or {}
    return dict(v["fault"]) if v.get("fault") else None


def _get(url: str, timeout: float = 3.0) -> Any:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "chabagan-release/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - the platform's own instances
        return json.loads(r.read().decode("utf-8"))


class LocalProcessDeployer:
    def __init__(self, state_file: Path, instances: list[Mapping[str, Any]], host: str = "127.0.0.1",
                 ready_timeout: float = 60.0, env: Optional[Mapping[str, str]] = None):
        self.state_file, self.host, self.ready_timeout = Path(state_file), host, ready_timeout
        self.spec = [{"name": str(i["name"]), "port": int(i["port"])} for i in instances]
        self.env = dict(env or {})

    # ------------------------------------------------------------------ state

    def _load(self) -> dict:
        try:
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _save(self, state: dict) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_file)

    def url(self, name: str) -> str:
        port = next(i["port"] for i in self.spec if i["name"] == name)
        return f"http://{self.host}:{port}"

    def instances(self) -> list[Mapping[str, Any]]:
        state = self._load()
        return [{"name": i["name"], "url": self.url(i["name"]), "version": state[i["name"]]["version"],
                 "pid": state[i["name"]].get("pid")} for i in self.spec if i["name"] in state]

    # ------------------------------------------------------------------ processes

    def _stop(self, pid: Optional[int]) -> None:
        if not pid:
            return
        try:
            if sys.platform == "win32":
                subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
            else:
                os.kill(pid, signal.SIGTERM)
        except OSError:
            pass

    def _start(self, name: str, version: str) -> int:
        port = next(i["port"] for i in self.spec if i["name"] == name)
        env = {**os.environ, **self.env, "CHABAGAN_INSTANCE": name, "CHABAGAN_VERSION": version,
               "CHABAGAN_WORKER": "external", "CHABAGAN_DEPLOYER": "local"}
        log = self.state_file.parent / f"{name}.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        flags = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW) if sys.platform == "win32" else 0
        with open(log, "ab") as out:
            proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "chabagan.adapters.api.app:app",
                                     "--host", self.host, "--port", str(port), "--log-level", "warning"],
                                    cwd=str(ROOT), env=env, stdout=out, stderr=out, creationflags=flags,
                                    start_new_session=sys.platform != "win32")
        return proc.pid

    def _wait_ready(self, name: str, version: str) -> None:
        deadline, last = time.time() + self.ready_timeout, "no answer"
        while time.time() < deadline:
            try:
                _get(self.url(name) + "/ready")
                seen = _get(self.url(name) + "/health").get("version")
                if seen == version:
                    return
                last = f"/health reports version {seen}"
            except Exception as exc:  # noqa: BLE001 - not up yet
                last = f"{type(exc).__name__}: {exc}"
            time.sleep(0.5)
        raise TimeoutError(f"{name} not ready on {version} after {self.ready_timeout:g}s ({last})")

    def set_version(self, instance: str, version: str) -> None:
        if instance not in {i["name"] for i in self.spec}:
            raise LookupError(f"unknown instance {instance}")
        state = self._load()
        self._stop((state.get(instance) or {}).get("pid"))
        time.sleep(0.5)  # let the port go
        pid = self._start(instance, version)
        state[instance] = {"pid": pid, "version": version, "started": datetime.now().astimezone().isoformat()}
        self._save(state)
        self._wait_ready(instance, version)

    def start_all(self, version: str) -> None:
        for i in self.spec:
            self.set_version(i["name"], version)

    def stop_all(self) -> None:
        state = self._load()
        for i in self.spec:
            self._stop((state.get(i["name"]) or {}).get("pid"))
        self._save({})


class HttpOwnTelemetry:
    """The platform's own request records, read from each instance's GET /meta/requests."""

    def __init__(self, deployer):
        self.deployer = deployer

    def sample(self, since: datetime) -> Mapping[str, Any]:
        requests, logs, missing = [], [], []
        for inst in self.deployer.instances():
            try:
                body = _get(f"{inst['url']}/meta/requests?since={urllib.request.quote(since.isoformat())}")
            except Exception as exc:  # noqa: BLE001 - an instance being replaced is expected to be away
                missing.append(f"{inst['name']}: {type(exc).__name__}")
                continue
            requests += body.get("requests", [])
            logs += body.get("logs", [])
        requests.sort(key=lambda r: r["at"])
        logs.sort(key=lambda row: row["at"])
        return {"requests": requests, "logs": logs, "unreachable": missing}
