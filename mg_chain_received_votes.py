"""Durable inbound phase-vote journal for an experimental validator node.

Only signature-verified votes from the configured fixed validator set are
stored. A validator can occupy one vote slot (height, round, phase) only once.
This journal is not a commit or finality mechanism.
"""
import json
import sqlite3
from pathlib import Path

from mg_chain_consensus_votes import PhaseVoteError, verify_phase_vote


class ReceivedVoteError(ValueError):
    """Invalid, untrusted, or conflicting inbound phase vote."""


class ReceivedVoteStore:
    """Persist verified inbound votes with SQLite WAL and fail-closed slots."""

    def __init__(self, path, validator_set):
        if path == ":memory:":
            raise ReceivedVoteError("A durable database path is required")
        if (not hasattr(validator_set, "validator_ids")
                or not hasattr(validator_set, "public_key")):
            raise ReceivedVoteError("A validated fixed validator set is required")
        self.path = str(Path(path))
        self.validator_set = validator_set
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS received_phase_votes (
                    validator_id TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    round INTEGER NOT NULL,
                    phase TEXT NOT NULL,
                    block_hash TEXT NOT NULL,
                    parent_hash TEXT NOT NULL,
                    vote_json BLOB NOT NULL,
                    PRIMARY KEY (validator_id, height, round, phase)
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS received_votes_target_idx
                ON received_phase_votes(height, round, phase, block_hash, parent_hash)
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def add_vote(self, vote, *, authenticated_peer_id=None):
        """Verify and persist one vote; exact retransmission is idempotent."""
        if not isinstance(vote, dict):
            raise ReceivedVoteError("Vote must be an object")
        validator_id = vote.get("validator_id")
        if authenticated_peer_id is not None and (
                not isinstance(authenticated_peer_id, str)
                or authenticated_peer_id not in self.validator_set.validator_ids):
            raise ReceivedVoteError("Authenticated peer is not a configured validator")
        try:
            public_key = self.validator_set.public_key(validator_id)
            verify_phase_vote(vote, public_key)
        except Exception as error:
            raise ReceivedVoteError("Vote is not valid for the configured validator set") from error
        if authenticated_peer_id is not None and authenticated_peer_id != validator_id:
            raise ReceivedVoteError("Authenticated peer identity does not match vote signer")

        encoded = json.dumps(vote, sort_keys=True, separators=(",", ":")).encode("ascii")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                """SELECT block_hash, parent_hash, vote_json
                   FROM received_phase_votes
                   WHERE validator_id=? AND height=? AND round=? AND phase=?""",
                (validator_id, vote["height"], vote["round"], vote["phase"]),
            ).fetchone()
            if existing:
                if (existing[0] != vote["block_hash"]
                        or existing[1] != vote["parent_hash"]
                        or bytes(existing[2]) != encoded):
                    raise ReceivedVoteError(
                        "Conflicting vote from validator for the same height/round/phase"
                    )
                db.execute("COMMIT")
                return {"accepted": True, "duplicate": True, "vote": json.loads(existing[2])}
            db.execute(
                """INSERT INTO received_phase_votes
                   (validator_id,height,round,phase,block_hash,parent_hash,vote_json)
                   VALUES(?,?,?,?,?,?,?)""",
                (validator_id, vote["height"], vote["round"], vote["phase"],
                 vote["block_hash"], vote["parent_hash"], encoded),
            )
            db.execute("COMMIT")
            return {"accepted": True, "duplicate": False, "vote": vote}
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def get_votes(self, *, height, round_number, phase, block_hash, parent_hash):
        """Return persisted votes for exactly one consensus target."""
        if type(height) is not int or height < 1:
            raise ReceivedVoteError("Height must be a positive integer")
        if type(round_number) is not int or round_number < 0:
            raise ReceivedVoteError("Round must be a non-negative integer")
        if phase not in {"PREVOTE", "PRECOMMIT"}:
            raise ReceivedVoteError("Unsupported vote phase")
        db = self._connect()
        try:
            rows = db.execute(
                """SELECT vote_json FROM received_phase_votes
                   WHERE height=? AND round=? AND phase=?
                     AND block_hash=? AND parent_hash=?
                   ORDER BY validator_id""",
                (height, round_number, phase, block_hash, parent_hash),
            ).fetchall()
            votes = [json.loads(row[0]) for row in rows]
        finally:
            db.close()
        # Reverify on read so database corruption cannot silently become evidence.
        for vote in votes:
            try:
                verify_phase_vote(
                    vote, self.validator_set.public_key(vote["validator_id"]))
            except Exception as error:
                raise ReceivedVoteError("Stored vote failed revalidation") from error
        return votes
