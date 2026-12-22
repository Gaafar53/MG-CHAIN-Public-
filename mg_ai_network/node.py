"""Offline-capable local AI node foundation.

This module deliberately has no network listener and executes no shell commands.
A host application supplies an on-device model adapter.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Callable, Protocol


class ModelAdapter(Protocol):
    """Interface implemented by a real on-device language-model runtime."""

    def __call__(self, prompt: str) -> str:
        """Generate a response locally from a prompt."""
        ...


class LocalAINode:
    """One independent phone-side AI node with bounded local event memory."""

    def __init__(
        self,
        database_path: str | Path,
        model: ModelAdapter,
        *,
        node_id: str,
        max_events: int = 2000,
        max_prompt_chars: int = 12000,
        max_response_chars: int = 12000,
    ) -> None:
        if not isinstance(node_id, str) or not node_id.strip():
            raise ValueError("node_id must be a non-empty string")
        if not callable(model):
            raise TypeError("model must be a callable local model adapter")
        if type(max_events) is not int or not 1 <= max_events <= 100000:
            raise ValueError("max_events must be between 1 and 100000")
        if type(max_prompt_chars) is not int or not 1 <= max_prompt_chars <= 100000:
            raise ValueError("invalid max_prompt_chars")
        if type(max_response_chars) is not int or not 1 <= max_response_chars <= 100000:
            raise ValueError("invalid max_response_chars")

        self.node_id = node_id.strip()
        self.model = model
        self.max_events = max_events
        self.max_prompt_chars = max_prompt_chars
        self.max_response_chars = max_response_chars
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=10000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS local_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_local_events_created "
                "ON local_events(created_at)"
            )

    def _record(self, event_type: str, payload: dict[str, str]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        with self._connect() as db:
            db.execute(
                "INSERT INTO local_events(created_at,event_type,payload) VALUES(?,?,?)",
                (time.time(), event_type, encoded),
            )
            db.execute(
                """
                DELETE FROM local_events
                WHERE id NOT IN (
                    SELECT id FROM local_events ORDER BY id DESC LIMIT ?
                )
                """,
                (self.max_events,),
            )

    def ask(self, prompt: str) -> str:
        """Run one local inference and store only this node's local interaction."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("prompt must be a non-empty string")
        if len(prompt) > self.max_prompt_chars:
            raise ValueError("prompt exceeds configured size limit")

        response = self.model(prompt)
        if not isinstance(response, str):
            raise TypeError("local model adapter must return a string")
        if len(response) > self.max_response_chars:
            raise ValueError("model response exceeds configured size limit")

        self._record("LOCAL_INFERENCE", {"prompt": prompt, "response": response})
        return response

    def recent_events(self, limit: int | None = None) -> list[dict[str, object]]:
        """Return recent local events; no data is transmitted to other devices."""
        if limit is None:
            limit = min(50, self.max_events)
        if type(limit) is not int or not 1 <= limit <= self.max_events:
            raise ValueError("limit must be between 1 and max_events")
        with self._connect() as db:
            rows = db.execute(
                """
                SELECT id, created_at, event_type, payload
                FROM local_events ORDER BY id DESC LIMIT ?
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
