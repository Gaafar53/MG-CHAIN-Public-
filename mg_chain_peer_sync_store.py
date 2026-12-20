"""Crash-safe journal for locally verified peer-sync batches.

Stored batches remain candidates only. This journal never advances a canonical
tip, chooses forks, commits blocks, or establishes consensus finality.
"""
import hashlib
from contextlib import closing
import json
import sqlite3
from pathlib import Path

from mg_chain_sync import BlockSyncError, validate_block_batch

MAX_JOURNAL_BATCH_BYTES = 8 * 1024 * 1024


class PeerSyncJournalError(ValueError):
    """Invalid, conflicting, or unrecoverable peer-sync journal operation."""


def _canonical_json(value):
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise PeerSyncJournalError("Batch is not canonical JSON data") from error
    if len(raw) > MAX_JOURNAL_BATCH_BYTES:
        raise PeerSyncJournalError("Batch exceeds journal size limit")
    return raw


class PeerSyncJournal:
    """Atomic SQLite journal for verified-but-uncommitted synchronization batches."""

    def __init__(self, path):
        self.path = str(Path(path))
        if self.path == ":memory:":
            raise PeerSyncJournalError("A durable database path is required")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS peer_sync_batches (
                    batch_id TEXT PRIMARY KEY,
                    start_height INTEGER NOT NULL,
                    start_parent_hash TEXT NOT NULL,
                    end_height INTEGER NOT NULL,
                    last_block_hash TEXT NOT NULL,
                    entries_json BLOB NOT NULL,
                    verified_state_json BLOB NOT NULL
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS peer_sync_height_idx
                ON peer_sync_batches(start_height, end_height)
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def save_verified_batch(
        self, entries, validator_public_keys, parent_state, *,
        start_height, start_parent_hash,
    ):
        """Revalidate and atomically persist a candidate batch, never a commit."""
        try:
            result = validate_block_batch(
                entries, validator_public_keys, parent_state,
                start_height=start_height,
                start_parent_hash=start_parent_hash,
            )
        except BlockSyncError as error:
            raise PeerSyncJournalError("Batch failed local verification") from error

        entries_raw = _canonical_json(entries)
        state_raw = _canonical_json(result["candidate_state"])
        identity_raw = _canonical_json({
            "start_height": start_height,
            "start_parent_hash": start_parent_hash,
            "entries": entries,
        })
        batch_id = hashlib.sha256(identity_raw).hexdigest()

        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT entries_json, verified_state_json FROM peer_sync_batches WHERE batch_id=?",
                (batch_id,),
            ).fetchone()
            if existing is not None:
                if existing != (entries_raw, state_raw):
                    raise PeerSyncJournalError("Batch identifier collision or stored data conflict")
                db.execute("COMMIT")
                stored = False
            else:
                db.execute("""
                    INSERT INTO peer_sync_batches
                    (batch_id, start_height, start_parent_hash, end_height,
                     last_block_hash, entries_json, verified_state_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    batch_id, start_height, start_parent_hash,
                    result["end_height"], result["last_block_hash"],
                    entries_raw, state_raw,
                ))
                db.execute("COMMIT")
                stored = True
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

        return {
            "batch_id": batch_id,
            "stored": stored,
            "idempotent_replay": not stored,
            "blocks_verified": result["blocks_verified"],
            "start_height": result["start_height"],
            "end_height": result["end_height"],
            "last_block_hash": result["last_block_hash"],
            "persisted_as_candidates": True,
            "committed": False,
            "finalized": False,
            "canonical_chain_changed": False,
            "fork_choice_performed": False,
        }

    def reverify_batch(
        self, batch_id, validator_public_keys, parent_state, *,
        expected_parent_hash,
    ):
        """Re-run every signature and state check after restart before reuse."""
        if not isinstance(batch_id, str) or len(batch_id) != 64:
            raise PeerSyncJournalError("Invalid batch identifier")
        with closing(self._connect()) as db:
            row = db.execute("""
                SELECT start_height, start_parent_hash, end_height,
                       last_block_hash, entries_json, verified_state_json
                FROM peer_sync_batches WHERE batch_id=?
            """, (batch_id,)).fetchone()
        if row is None:
            return None
        start_height, parent_hash, end_height, last_hash, raw_entries, raw_state = row
        if parent_hash != expected_parent_hash:
            raise PeerSyncJournalError("Trusted parent hash does not match stored batch")
        try:
            entries = json.loads(raw_entries)
            stored_state = json.loads(raw_state)
            result = validate_block_batch(
                entries, validator_public_keys, parent_state,
                start_height=start_height, start_parent_hash=parent_hash,
            )
        except (ValueError, TypeError, KeyError, BlockSyncError) as error:
            raise PeerSyncJournalError("Stored batch failed recovery verification") from error
        if (
            result["end_height"] != end_height
            or result["last_block_hash"] != last_hash
            or result["candidate_state"] != stored_state
        ):
            raise PeerSyncJournalError("Stored batch differs from re-executed result")
        return {
            "batch_id": batch_id,
            "valid": True,
            "blocks_verified": result["blocks_verified"],
            "start_height": start_height,
            "end_height": end_height,
            "last_block_hash": last_hash,
            "candidate_state": result["candidate_state"],
            "reverified_after_restart": True,
            "committed": False,
            "finalized": False,
            "canonical_chain_changed": False,
        }

    def list_batches(self, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise PeerSyncJournalError("Limit must be an integer from 1 to 1000")
        with closing(self._connect()) as db:
            rows = db.execute("""
                SELECT batch_id, start_height, end_height, last_block_hash
                FROM peer_sync_batches
                ORDER BY start_height, batch_id LIMIT ?
            """, (limit,)).fetchall()
        return [
            {"batch_id": row[0], "start_height": row[1],
             "end_height": row[2], "last_block_hash": row[3]}
            for row in rows
        ]

    def integrity_check(self):
        with closing(self._connect()) as db:
            result = db.execute("PRAGMA integrity_check").fetchone()[0]
        if result != "ok":
            raise PeerSyncJournalError("SQLite integrity check failed")
        return {"ok": True, "canonical_chain_changed": False}
