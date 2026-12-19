"""Experimental durable lock state machine for MG-CHAIN.

This module verifies PREVOTE quorum evidence before persisting a lock.
It is not a complete BFT protocol: round-change messages, nil-vote rules,
networking, commit, and finality are intentionally out of scope.
"""
from contextlib import closing
import json
import sqlite3
from pathlib import Path

from mg_chain_consensus_votes import PhaseVoteError, verify_phase_vote


class LockStateError(ValueError):
    """Invalid lock transition or PREVOTE proof."""


class LockStateStore:
    """Crash-persistent per-height lock records with fail-closed transitions."""

    def __init__(self, path, validator_set):
        if path == ":memory:":
            raise LockStateError("A durable database path is required")
        if not hasattr(validator_set, "quorum") or not hasattr(validator_set, "public_key"):
            raise LockStateError("A validated fixed validator set is required")
        self.path = str(Path(path))
        self.validator_set = validator_set
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS height_locks (
                    height INTEGER PRIMARY KEY,
                    round INTEGER NOT NULL,
                    block_hash TEXT NOT NULL,
                    parent_hash TEXT NOT NULL,
                    proof_json BLOB NOT NULL
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def get_lock(self, height):
        if type(height) is not int or height < 1:
            raise LockStateError("Height must be a positive integer")
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT round, block_hash, parent_hash, proof_json FROM height_locks WHERE height=?",
                (height,),
            ).fetchone()
        if row is None:
            return {"height": height, "locked": False, "round": None,
                    "block_hash": None, "parent_hash": None, "proof": []}
        return {"height": height, "locked": True, "round": row[0],
                "block_hash": row[1], "parent_hash": row[2],
                "proof": json.loads(row[3])}

    def _verify_prevote_quorum(self, votes, *, height, round_number,
                               block_hash, parent_hash):
        if type(height) is not int or height < 1:
            raise LockStateError("Height must be a positive integer")
        if type(round_number) is not int or round_number < 0:
            raise LockStateError("Round must be a non-negative integer")
        if not isinstance(votes, list):
            raise LockStateError("PREVOTE proof must be a list")
        seen = set()
        for vote in votes:
            if not isinstance(vote, dict) or vote.get("phase") != "PREVOTE":
                raise LockStateError("Lock proof must contain PREVOTE messages only")
            identity = vote.get("validator_id")
            try:
                key = self.validator_set.public_key(identity)
                verify_phase_vote(vote, key)
            except Exception as error:
                raise LockStateError("Invalid or unknown PREVOTE signer") from error
            if (vote["height"] != height or vote["round"] != round_number
                    or vote["block_hash"] != block_hash
                    or vote["parent_hash"] != parent_hash):
                raise LockStateError("PREVOTE proof target mismatch")
            if identity in seen:
                raise LockStateError("Duplicate PREVOTE signer")
            seen.add(identity)
        if len(seen) < self.validator_set.quorum:
            raise LockStateError("PREVOTE quorum not reached")
        return votes

    def apply_prevote_quorum(self, votes, *, height, round_number,
                             block_hash, parent_hash):
        """Create or advance a lock from a verified matching PREVOTE quorum.

        A conflicting target is always rejected until a separately reviewed
        safe round-change protocol authorizes it. A higher-round PREVOTE quorum
        alone is not sufficient to replace an existing lock.
        """
        proof = self._verify_prevote_quorum(
            votes, height=height, round_number=round_number,
            block_hash=block_hash, parent_hash=parent_hash,
        )
        encoded = json.dumps(proof, sort_keys=True, separators=(",", ":"))
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT round, block_hash, parent_hash FROM height_locks WHERE height=?",
                (height,),
            ).fetchone()
            if row is not None:
                old_round, old_hash, old_parent = row
                if parent_hash != old_parent:
                    raise LockStateError("Parent mismatch cannot replace an existing height lock")
                if round_number < old_round:
                    raise LockStateError("Stale PREVOTE proof cannot change the lock")
                if block_hash != old_hash:
                    raise LockStateError(
                        "Conflicting target requires a strictly higher-round proof and a reviewed safe round-change protocol"
                    )
                if round_number == old_round:
                    db.execute("COMMIT")
                    return self.get_lock(height)
            db.execute("""
                INSERT INTO height_locks(height, round, block_hash, parent_hash, proof_json)
                VALUES(?,?,?,?,?)
                ON CONFLICT(height) DO UPDATE SET
                    round=excluded.round, block_hash=excluded.block_hash,
                    parent_hash=excluded.parent_hash, proof_json=excluded.proof_json
            """, (height, round_number, block_hash, parent_hash, encoded))
            db.execute("COMMIT")
            return self.get_lock(height)
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()
