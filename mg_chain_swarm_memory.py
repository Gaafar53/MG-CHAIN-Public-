"""Local, bounded, append-only event memory for MG-SWARM AI v0.1."""

import json
from contextlib import closing
import sqlite3
import threading
import time
from pathlib import Path


class SwarmMemoryError(ValueError):
    pass


class SwarmMemory:
    def __init__(self, path, *, max_events=5000):
        if type(max_events) is not int or not 1 <= max_events <= 100000:
            raise SwarmMemoryError("max_events must be between 1 and 100000")

        self.path = str(Path(path))
        self.max_events = max_events
        self._lock = threading.Lock()

        Path(self.path).parent.mkdir(parents=True, exist_ok=True)

        with closing(self._connect()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS swarm_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_swarm_events_created
                ON swarm_events(created_at)
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def record(self, event_type, payload):
        if not isinstance(event_type, str) or not event_type:
            raise SwarmMemoryError("event_type must be a non-empty string")
        if len(event_type) > 64:
            raise SwarmMemoryError("event_type is too long")
        if not isinstance(payload, dict):
            raise SwarmMemoryError("payload must be a dictionary")

        try:
            encoded = json.dumps(
                payload, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False,
            )
        except (TypeError, ValueError, RecursionError) as error:
            raise SwarmMemoryError("payload must contain valid JSON data") from error

        if len(encoded.encode("utf-8")) > 8192:
            raise SwarmMemoryError("event payload exceeds 8192 bytes")

        with self._lock, closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO swarm_events(created_at, event_type, payload_json) "
                "VALUES (?, ?, ?)",
                (time.time(), event_type, encoded),
            )
            db.execute("""
                DELETE FROM swarm_events
                WHERE id NOT IN (
                    SELECT id FROM swarm_events
                    ORDER BY id DESC LIMIT ?
                )
            """, (self.max_events,))

        return True

    def recent(self, limit=50):
        if type(limit) is not int or not 1 <= limit <= self.max_events:
            raise SwarmMemoryError("limit is outside the allowed range")

        with self._lock, closing(self._connect()) as db, db:
            rows = db.execute(
                """
                SELECT id, created_at, event_type, payload_json
                FROM swarm_events ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [
            {
                "id": row[0],
                "created_at": row[1],
                "event_type": row[2],
                "payload": json.loads(row[3]),
            }
            for row in rows
        ]

    def count(self):
        with self._lock, closing(self._connect()) as db, db:
            return db.execute(
                "SELECT COUNT(*) FROM swarm_events"
            ).fetchone()[0]
