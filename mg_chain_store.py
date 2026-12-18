"""Durable SQLite journal for validated MG-CHAIN candidate blocks.

This stores candidate data for recovery and review. It deliberately does not
advance a canonical chain tip, commit a block, or claim consensus finality.
"""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from mg_chain_state import StateTransitionError, state_root, validate_state

MAX_RECORD_BYTES = 16 * 1024 * 1024


class CandidateStoreError(ValueError):
    """Raised when candidate data cannot safely be stored or recovered."""


def _json_bytes(value):
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise CandidateStoreError("Candidate contains invalid JSON data") from error


class CandidateStore:
    """SQLite-backed candidate journal; no canonical-chain mutation occurs."""

    def __init__(self, path):
        self.path = str(Path(path))
        if self.path == ":memory:":
            raise CandidateStoreError("A durable file path is required")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS candidates (
                    block_hash TEXT PRIMARY KEY,
                    height INTEGER NOT NULL,
                    parent_hash TEXT NOT NULL,
                    state_root TEXT NOT NULL,
                    block_json BLOB NOT NULL,
                    state_json BLOB NOT NULL,
                    certificate_json BLOB NOT NULL
                )
            """)
            db.execute(
                "CREATE INDEX IF NOT EXISTS candidates_height_idx "
                "ON candidates(height)"
            )

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA synchronous=FULL")
            yield db
        finally:
            db.close()

    def save_candidate(self, block, candidate):
        """Persist a validated candidate without marking it committed/finalized."""
        if not isinstance(block, dict) or not isinstance(candidate, dict):
            raise CandidateStoreError("Block and candidate must be objects")
        if candidate.get("valid") is not True or candidate.get("staged") is not True:
            raise CandidateStoreError("Only valid staged candidates may be stored")
        if any(candidate.get(flag) is not False for flag in (
            "committed", "finalized", "persisted", "canonical_chain_changed"
        )):
            raise CandidateStoreError("Candidate status flags are inconsistent")
        try:
            validate_state(candidate["candidate_state"])
            calculated_root = state_root(candidate["candidate_state"])
        except (KeyError, StateTransitionError) as error:
            raise CandidateStoreError("Candidate state is invalid") from error

        if (
            type(candidate.get("height")) is not int
            or candidate["height"] != block.get("height")
            or candidate.get("block_hash") != block.get("block_hash")
            or candidate.get("candidate_state_root") != calculated_root
            or block.get("parent_hash") is None
        ):
            raise CandidateStoreError("Candidate metadata or state root mismatch")

        block_bytes = _json_bytes(block)
        state_bytes = _json_bytes(candidate["candidate_state"])
        certificate_bytes = _json_bytes(candidate.get("certificate"))
        if max(len(block_bytes), len(state_bytes), len(certificate_bytes)) > MAX_RECORD_BYTES:
            raise CandidateStoreError("Candidate record exceeds size limit")

        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """INSERT INTO candidates
                    (block_hash, height, parent_hash, state_root,
                     block_json, state_json, certificate_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        candidate["block_hash"], candidate["height"],
                        block["parent_hash"], calculated_root,
                        block_bytes, state_bytes, certificate_bytes,
                    ),
                )
                db.execute("COMMIT")
        except sqlite3.IntegrityError as error:
            raise CandidateStoreError("Candidate block hash already exists") from error
        except sqlite3.Error as error:
            raise CandidateStoreError("Candidate storage transaction failed") from error

        return {
            "stored": True,
            "block_hash": candidate["block_hash"],
            "height": candidate["height"],
            "state_root": calculated_root,
            "committed": False,
            "finalized": False,
            "canonical_chain_changed": False,
        }

    def get_candidate(self, block_hash):
        with self._connect() as db:
            row = db.execute(
                """SELECT height, parent_hash, state_root, block_json,
                          state_json, certificate_json
                   FROM candidates WHERE block_hash = ?""",
                (block_hash,),
            ).fetchone()
        if row is None:
            return None
        try:
            block = json.loads(row[3])
            state = json.loads(row[4])
            certificate = json.loads(row[5])
            validate_state(state)
            if state_root(state) != row[2]:
                raise CandidateStoreError("Recovered state root mismatch")
            if block.get("block_hash") != block_hash or block.get("height") != row[0]:
                raise CandidateStoreError("Recovered block metadata mismatch")
            if block.get("parent_hash") != row[1]:
                raise CandidateStoreError("Recovered parent hash mismatch")
        except (ValueError, TypeError, KeyError, StateTransitionError) as error:
            raise CandidateStoreError("Stored candidate failed recovery validation") from error
        return {
            "block": block,
            "candidate_state": state,
            "certificate": certificate,
            "state_root": row[2],
            "committed": False,
            "finalized": False,
        }

    def list_candidates(self, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise CandidateStoreError("Limit must be an integer from 1 to 1000")
        with self._connect() as db:
            rows = db.execute(
                "SELECT block_hash, height, state_root FROM candidates "
                "ORDER BY height, block_hash LIMIT ?", (limit,)
            ).fetchall()
        return [
            {"block_hash": row[0], "height": row[1], "state_root": row[2]}
            for row in rows
        ]

    def integrity_check(self):
        with self._connect() as db:
            result = db.execute("PRAGMA integrity_check").fetchone()[0]
        if result != "ok":
            raise CandidateStoreError("SQLite integrity check failed")
        return {"ok": True, "canonical_chain_changed": False}
