"""SQLite event store (AuditStore port).

- Every incident's history is an append-only table; state is folded from it.
- append() runs in one IMMEDIATE transaction: it re-reads the current status,
  checks the expected status (optimistic concurrency, so two API instances
  cannot both move the same incident), writes the events and the
  idempotency record together. A replayed key can never apply twice.
- Transactional outbox: action dispatch and notifications are written in the
  same transaction as the state change that causes them, and a separate worker
  claims them under a lease. A worker that dies mid-message loses its lease and
  another worker takes the message over; the idempotency key keeps the side
  effect single. Several API instances and workers share this one file (WAL).
- Survives restarts: the file is the source of truth (data/platform.db).
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Mapping, Optional

from chabagan.core.errors import DuplicateKey, InvalidTransition, Unavailable
from chabagan.core.lifecycle import HistoryEvent, check_transition
from chabagan.core.ports import NewEvent, OutboxMessage, OutboxRecord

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
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key TEXT NOT NULL UNIQUE,
    stream_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    created TEXT NOT NULL,
    available_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    lease_owner TEXT,
    lease_until TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    result TEXT,
    done_at TEXT
);
CREATE INDEX IF NOT EXISTS outbox_ready ON outbox(status, available_at);
CREATE TABLE IF NOT EXISTS heartbeats (name TEXT PRIMARY KEY, ts TEXT NOT NULL, info TEXT NOT NULL);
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
               idempotency: Optional[tuple[str, Mapping[str, Any]]] = None,
               outbox: tuple[OutboxMessage, ...] | list[OutboxMessage] = ()) -> list[HistoryEvent]:
        if timestamp.tzinfo is None:
            raise ValueError("history timestamps must carry a UTC offset")
        with self._lock:
            cur = self._conn.cursor()
            try:
                cur.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise Unavailable("the state store cannot be written", detail=str(exc)) from exc
            try:
                # The key is checked before the status: a second submission of an applied action is a
                # duplicate (answered as a replay), whatever state the first one has moved the incident to.
                if idempotency is not None and cur.execute(
                        "SELECT 1 FROM idempotency WHERE key = ?", (idempotency[0],)).fetchone():
                    raise DuplicateKey(f"idempotency key {idempotency[0]!r} was already applied")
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
                self._enqueue(cur, incident_id, outbox, timestamp)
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

    # ------------------------------------------------------------------ transactional outbox

    @staticmethod
    def _enqueue(cur, stream_id: str, messages, timestamp: datetime) -> None:
        for m in messages:
            at = (m.available_at or timestamp).isoformat()
            # the same dedupe key already queued or done: enqueueing it again is a no-op
            cur.execute("INSERT OR IGNORE INTO outbox(dedupe_key, stream_id, kind, payload, created, available_at) "
                        "VALUES (?, ?, ?, ?, ?, ?)", (m.dedupe_key, stream_id, m.kind,
                                                      json.dumps(m.payload, default=_json_default),
                                                      timestamp.isoformat(), at))

    def enqueue(self, stream_id: str, messages: list[OutboxMessage], timestamp: datetime) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                self._enqueue(cur, stream_id, messages, timestamp)
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise

    _COLS = "id, dedupe_key, stream_id, kind, payload, created, available_at, attempts, lease_owner, status, result"

    @staticmethod
    def _records(rows) -> list[OutboxRecord]:
        return [OutboxRecord(id=r[0], dedupe_key=r[1], stream_id=r[2], kind=r[3], payload=json.loads(r[4]),
                             created=datetime.fromisoformat(r[5]), available_at=datetime.fromisoformat(r[6]),
                             attempts=r[7], lease_owner=r[8], status=r[9],
                             result=json.loads(r[10]) if r[10] else None) for r in rows]

    def claim(self, worker: str, now: datetime, lease_seconds: float, limit: int = 1,
              kinds: Optional[tuple[str, ...]] = None) -> list[OutboxRecord]:
        """Lease up to `limit` ready messages to one worker. An expired lease (a dead worker) is claimable again."""
        until = (now + timedelta(seconds=lease_seconds)).isoformat()
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                q = (f"SELECT {self._COLS} FROM outbox WHERE status = 'pending' AND available_at <= ? "
                     "AND (lease_until IS NULL OR lease_until < ?)")
                args: list[Any] = [now.isoformat(), now.isoformat()]
                if kinds:
                    q += f" AND kind IN ({','.join('?' * len(kinds))})"
                    args += list(kinds)
                rows = cur.execute(q + " ORDER BY id LIMIT ?", args + [limit]).fetchall()
                for r in rows:
                    cur.execute("UPDATE outbox SET lease_owner = ?, lease_until = ?, attempts = attempts + 1 "
                                "WHERE id = ?", (worker, until, r[0]))
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return [OutboxRecord(**{**r.__dict__, "attempts": r.attempts + 1, "lease_owner": worker})
                for r in self._records(rows)]

    def complete(self, message_id: int, worker: str, result: Mapping[str, Any], now: datetime) -> bool:
        """Mark done, only by the worker that still holds the lease (one whose lease expired cannot)."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE outbox SET status = 'done', result = ?, done_at = ?, lease_until = NULL "
                "WHERE id = ? AND lease_owner = ? AND status = 'pending'",
                (json.dumps(result, default=_json_default), now.isoformat(), message_id, worker))
        return cur.rowcount == 1

    def release(self, message_id: int, worker: str, error: str, now: datetime, retry_at: Optional[datetime],
                dead: bool = False) -> None:
        """A failed attempt: retry later (backoff), or park the message as dead for an operator."""
        with self._lock:
            self._conn.execute(
                "UPDATE outbox SET status = ?, result = ?, available_at = ?, lease_owner = NULL, lease_until = NULL, "
                "done_at = ? WHERE id = ? AND lease_owner = ?",
                ("dead" if dead else "pending", json.dumps({"error": error}), (retry_at or now).isoformat(),
                 now.isoformat() if dead else None, message_id, worker))

    def outbox_messages(self, stream_id: Optional[str] = None, limit: int = 200) -> list[OutboxRecord]:
        with self._lock:
            if stream_id:
                rows = self._conn.execute(f"SELECT {self._COLS} FROM outbox WHERE stream_id = ? ORDER BY id DESC "
                                          "LIMIT ?", (stream_id, limit)).fetchall()
            else:
                rows = self._conn.execute(f"SELECT {self._COLS} FROM outbox ORDER BY id DESC LIMIT ?",
                                          (limit,)).fetchall()
        return self._records(rows)

    def outbox_by_key(self, dedupe_key: str) -> Optional[OutboxRecord]:
        with self._lock:
            rows = self._conn.execute(f"SELECT {self._COLS} FROM outbox WHERE dedupe_key = ?", (dedupe_key,)).fetchall()
        recs = self._records(rows)
        return recs[0] if recs else None

    def outbox_stats(self, now: datetime) -> dict:
        with self._lock:
            rows = self._conn.execute("SELECT status, kind, COUNT(*) FROM outbox GROUP BY status, kind").fetchall()
            ready = self._conn.execute("SELECT MIN(available_at) FROM outbox WHERE status = 'pending' AND "
                                       "available_at <= ?", (now.isoformat(),)).fetchone()[0]
        by: dict[str, dict[str, int]] = {}
        for status, kind, n in rows:
            by.setdefault(status, {})[kind] = n
        oldest = (now - datetime.fromisoformat(ready)).total_seconds() if ready else 0.0
        claimed = sum(by.get("claimed", {}).values())
        pending = sum(by.get("pending", {}).values())
        return {"depth": pending + claimed, "pending": pending, "claimed": claimed,
                "oldest_ready_age_seconds": round(max(0.0, oldest), 1),
                "by_status": by, "done": sum(by.get("done", {}).values()), "dead": sum(by.get("dead", {}).values())}

    def action_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_type, COUNT(*) FROM history "
                "WHERE event_type IN ('action_executed', 'action_refused', 'action_replayed') "
                "GROUP BY event_type").fetchall()
            dead = self._conn.execute("SELECT COUNT(*) FROM outbox WHERE status = 'dead'").fetchone()[0]
        counts = {r[0]: int(r[1]) for r in rows}
        return {"executed": counts.get("action_executed", 0), "failed": int(dead),
                "refused": counts.get("action_refused", 0), "replayed": counts.get("action_replayed", 0)}

    # ------------------------------------------------------------------ heartbeats (dead-man's switch)

    def beat(self, name: str, now: datetime, info: Mapping[str, Any]) -> None:
        with self._lock:
            self._conn.execute("INSERT OR REPLACE INTO heartbeats(name, ts, info) VALUES (?, ?, ?)",
                               (name, now.isoformat(), json.dumps(info, default=_json_default)))

    def heartbeats(self) -> dict[str, tuple[datetime, dict]]:
        with self._lock:
            rows = self._conn.execute("SELECT name, ts, info FROM heartbeats").fetchall()
        return {r[0]: (datetime.fromisoformat(r[1]), json.loads(r[2])) for r in rows}

    def close(self) -> None:
        self._conn.close()
