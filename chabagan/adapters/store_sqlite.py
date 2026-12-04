"""SQLite event store (AuditStore port).

- Every incident's history is an append-only table; state is folded from it.
- append() runs in one IMMEDIATE transaction: it re-reads the current status,
  checks the expected status (optimistic concurrency, so two API instances
  cannot both move the same incident), writes the events and the
  idempotency record together. A replayed key can never apply twice.
- Survives restarts: the file is the source of truth (data/platform.db).
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Optional

from chabagan.core.errors import DuplicateKey, InvalidTransition, Unavailable
from chabagan.core.lifecycle import HistoryEvent, check_transition
from chabagan.core.ports import NewEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS history (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    note TEXT NOT NULL,
    data TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT
);
CREATE INDEX IF NOT EXISTS history_incident ON history(incident_id, seq);
CREATE TABLE IF NOT EXISTS idempotency (
    key TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
"""


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (set, frozenset, tuple)):
        return list(value)
    return str(value)


class SqliteEventStore:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()  # one connection shared by API worker threads
        self._conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False, timeout=10)
        self._conn.execute("PRAGMA journal_mode=WAL" if self.path != ":memory:" else "PRAGMA journal_mode=MEMORY")
        self._conn.executescript(SCHEMA)

    # ------------------------------------------------------------------ reads

    def _rows_to_events(self, rows) -> list[HistoryEvent]:
        return [
            HistoryEvent(seq=r[0], incident_id=r[1], event_type=r[2], timestamp=datetime.fromisoformat(r[3]),
                         actor=r[4], role=r[5], note=r[6], data=json.loads(r[7]), from_status=r[8], to_status=r[9])
            for r in rows
        ]

    def load(self, incident_id: str) -> list[HistoryEvent]:
        with self._lock:
            rows = self._conn.execute(
            "SELECT seq, incident_id, event_type, ts, actor, role, note, data, from_status, to_status "
                "FROM history WHERE incident_id = ? ORDER BY seq", (incident_id,)).fetchall()
        return self._rows_to_events(rows)

    def incident_ids(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT incident_id, MIN(seq) FROM history GROUP BY incident_id ORDER BY MIN(seq)").fetchall()
        return [r[0] for r in rows]

    def idempotent_outcome(self, key: str) -> Optional[Mapping[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT outcome FROM idempotency WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def healthy(self) -> bool:
        try:
            with self._lock:
                self._conn.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    # ------------------------------------------------------------------ writes

    def next_incident_id(self) -> str:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                row = cur.execute("SELECT value FROM counters WHERE name = 'incident'").fetchone()
                value = (row[0] if row else 0) + 1
                cur.execute("INSERT OR REPLACE INTO counters(name, value) VALUES ('incident', ?)", (value,))
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return f"INC-{value:03d}"

    def _current_status(self, cur, incident_id: str) -> Optional[str]:
        row = cur.execute(
            "SELECT to_status FROM history WHERE incident_id = ? AND to_status IS NOT NULL "
            "ORDER BY seq DESC LIMIT 1", (incident_id,)).fetchone()
        return row[0] if row else None

    def append(self, incident_id: str, events: list[NewEvent], timestamp: datetime,
               expected_status: Optional[str],
               idempotency: Optional[tuple[str, Mapping[str, Any]]] = None) -> list[HistoryEvent]:
        if timestamp.tzinfo is None:
            raise ValueError("history timestamps must carry a UTC offset")
        with self._lock:
            cur = self._conn.cursor()
            try:
                cur.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise Unavailable("the state store cannot be written", detail=str(exc)) from exc
            try:
                status = self._current_status(cur, incident_id)
                if status != expected_status:
                    raise InvalidTransition(
                        f"{incident_id} is {status}, not {expected_status}",
                        detail="another request changed this incident first; reload and retry", state=status)
                if idempotency is not None:
                    key, outcome = idempotency
                    try:
                        cur.execute("INSERT INTO idempotency(key, incident_id, outcome, ts) VALUES (?, ?, ?, ?)",
                                    (key, incident_id, json.dumps(outcome, default=_json_default),
                                     timestamp.isoformat()))
                    except sqlite3.IntegrityError as exc:
                        raise DuplicateKey(f"idempotency key {key!r} was already applied") from exc
                written = []
                for e in events:
                    from_status = status
                    if e.to_status:
                        check_transition(status, e.to_status)
                        status = e.to_status
                    cur.execute(
                        "INSERT INTO history(incident_id, event_type, ts, actor, role, note, data, from_status, "
                        "to_status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (incident_id, e.event_type, timestamp.isoformat(), e.actor, e.role, e.note,
                         json.dumps(e.data, default=_json_default), from_status if e.to_status else None,
                         e.to_status))
                    written.append(cur.lastrowid)
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        placeholders = ",".join("?" * len(written))
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, incident_id, event_type, ts, actor, role, note, data, from_status, to_status "
                f"FROM history WHERE seq IN ({placeholders}) ORDER BY seq", written).fetchall() if written else []
        return self._rows_to_events(rows)

    def close(self) -> None:
        self._conn.close()
