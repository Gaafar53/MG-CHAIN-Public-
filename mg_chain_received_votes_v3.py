"""Durable, validator-set-bound inbound vote journal for protocol V3.

This journal stores verified vote evidence only. It does not commit blocks,
authorize unlocks, or establish finality.
"""
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

from mg_chain_consensus_votes_v3 import (
    V3VoteError,
    validator_set_hash_v3,
    verify_vote_v3,
)

PEER_ID_RE = re.compile(r"^mgp1-[0-9a-f]{64}$")
MAX_STORED_VOTE_BYTES = 64 * 1024


class ReceivedVoteV3Error(ValueError):
    """Invalid, untrusted, or conflicting V3 vote."""


class V3ReceivedVoteStore:
    """Persist verified V3 votes for one fixed validator set and epoch."""

    def __init__(self, path, validator_public_keys, *, validator_set_epoch):
        if not isinstance(path, (str, Path)) or str(path) == ":memory:":
            raise ReceivedVoteV3Error("A durable database path is required")
        if not isinstance(validator_public_keys, dict):
            raise ReceivedVoteV3Error("Validator public keys must be a mapping")

        try:
            self.validator_set_hash = validator_set_hash_v3(
                validator_set_epoch, validator_public_keys
            )
        except V3VoteError as error:
            raise ReceivedVoteV3Error(
                "Invalid fixed V3 validator set"
            ) from error

        self.path = str(Path(path))
        self.validator_public_keys = dict(validator_public_keys)
        self.validator_set_epoch = validator_set_epoch
        self.validator_count = len(self.validator_public_keys)
        self.quorum = 2 * ((self.validator_count - 1) // 3) + 1

        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS received_phase_votes_v3 (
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
                CREATE INDEX IF NOT EXISTS received_votes_v3_target_idx
                ON received_phase_votes_v3(
                    height, round, phase, block_hash, parent_hash
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS received_vote_v3_sources (
                    validator_id TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    round INTEGER NOT NULL,
                    phase TEXT NOT NULL,
                    source_peer_id TEXT NOT NULL,
                    PRIMARY KEY (
                        validator_id, height, round, phase, source_peer_id
                    )
                )
            """)

    def _connect(self):
        db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _verify(self, vote):
        try:
            verify_vote_v3(
                vote,
                self.validator_public_keys,
                expected_validator_set_epoch=self.validator_set_epoch,
            )
        except (V3VoteError, KeyError, TypeError) as error:
            raise ReceivedVoteV3Error(
                "Vote is invalid for the configured V3 validator set"
            ) from error

    @staticmethod
    def _validate_source_peer_id(source_peer_id):
        if source_peer_id is not None and (
            not isinstance(source_peer_id, str)
            or not PEER_ID_RE.fullmatch(source_peer_id)
        ):
            raise ReceivedVoteV3Error(
                "Authenticated source peer identity is malformed"
            )

    def add_vote(self, vote, *, authenticated_peer_id=None):
        """Verify and persist one vote; exact retransmission is idempotent."""
        if not isinstance(vote, dict):
            raise ReceivedVoteV3Error("Vote must be an object")
        self._validate_source_peer_id(authenticated_peer_id)
        self._verify(vote)

        try:
            encoded = json.dumps(
                vote, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False,
            ).encode("ascii")
        except (TypeError, ValueError, RecursionError) as error:
            raise ReceivedVoteV3Error("Vote cannot be safely serialized") from error

        if len(encoded) > MAX_STORED_VOTE_BYTES:
            raise ReceivedVoteV3Error("Vote exceeds the storage size limit")

        validator_id = vote["validator_id"]
        slot = (
            validator_id, vote["height"], vote["round"], vote["phase"]
        )

        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                existing = db.execute(
                    """SELECT block_hash, parent_hash, vote_json
                       FROM received_phase_votes_v3
                       WHERE validator_id=? AND height=? AND round=? AND phase=?""",
                    slot,
                ).fetchone()

                if existing:
                    if (
                        existing[0] != vote["block_hash"]
                        or existing[1] != vote["parent_hash"]
                        or bytes(existing[2]) != encoded
                    ):
                        raise ReceivedVoteV3Error(
                            "Conflicting V3 vote for the same validator slot"
                        )
                    duplicate = True
                    stored_vote = json.loads(bytes(existing[2]).decode("ascii"))
                else:
                    db.execute(
                        """INSERT INTO received_phase_votes_v3
                           (validator_id,height,round,phase,block_hash,
                            parent_hash,vote_json)
                           VALUES(?,?,?,?,?,?,?)""",
                        (
                            validator_id, vote["height"], vote["round"],
                            vote["phase"], vote["block_hash"],
                            vote["parent_hash"], encoded,
                        ),
                    )
                    duplicate = False
                    stored_vote = vote

                # Source attribution is independent of the vote's signer.
                if authenticated_peer_id is not None:
                    db.execute(
                        """INSERT OR IGNORE INTO received_vote_v3_sources
                           (validator_id,height,round,phase,source_peer_id)
                           VALUES(?,?,?,?,?)""",
                        (*slot, authenticated_peer_id),
                    )

                db.execute("COMMIT")
                return {
                    "accepted": True,
                    "duplicate": duplicate,
                    "vote": stored_vote,
                }
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    def get_votes(
        self, *, height, round_number, phase, block_hash, parent_hash
    ):
        """Return reverified votes for exactly one V3 target."""
        if type(height) is not int or height < 1:
            raise ReceivedVoteV3Error("Height must be positive")
        if type(round_number) is not int or round_number < 0:
            raise ReceivedVoteV3Error("Round must be non-negative")
        if phase not in {"PREVOTE", "PRECOMMIT"}:
            raise ReceivedVoteV3Error("Unsupported V3 vote phase")

        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT vote_json FROM received_phase_votes_v3
                   WHERE height=? AND round=? AND phase=?
                     AND block_hash=? AND parent_hash=?
                   ORDER BY validator_id""",
                (height, round_number, phase, block_hash, parent_hash),
            ).fetchall()

        votes = []
        for (raw_vote,) in rows:
            try:
                vote = json.loads(bytes(raw_vote).decode("ascii"))
            except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as error:
                raise ReceivedVoteV3Error(
                    "Stored V3 vote is not valid JSON"
                ) from error
            self._verify(vote)
            votes.append(vote)
        return votes

    def get_source_peer_ids(
        self, *, validator_id, height, round_number, phase
    ):
        """Return authenticated transport peers that relayed one vote."""
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT source_peer_id FROM received_vote_v3_sources
                   WHERE validator_id=? AND height=? AND round=? AND phase=?
                   ORDER BY source_peer_id""",
                (validator_id, height, round_number, phase),
            ).fetchall()
        return [row[0] for row in rows]
