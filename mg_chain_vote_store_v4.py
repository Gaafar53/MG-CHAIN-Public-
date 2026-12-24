"""Durable local V4 vote journal with fail-closed anti-equivocation.

A vote is persisted in a FULL-synchronous SQLite transaction before it is
returned to the caller. Without a reviewed round-change/unlock protocol, one
validator may cast only one target per height and phase. This local journal
cannot prevent an administrator from rolling back or replacing its database.
"""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from mg_chain_consensus_votes_v4 import (
    V4VoteError, create_vote_v4, validator_id_v4,
    validator_set_hash_v4, verify_vote_v4,
)

MAX_VOTE_JSON_BYTES = 64 * 1024


class V4VoteStoreError(ValueError):
    """Invalid, conflicting, or unrecoverable durable V4 vote state."""


def _canonical_json(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise V4VoteStoreError("Vote record is not canonical JSON") from error


class V4VoteJournal:
    """Persist one V4 validator's votes before they are exposed for broadcast."""

    def __init__(self, path, signing_key, validator_public_keys, *,
                 validator_set_epoch):
        if path == ":memory:":
            raise V4VoteStoreError("A durable database path is required")
        try:
            self.validator_set_hash = validator_set_hash_v4(
                validator_set_epoch, validator_public_keys)
            public_der = signing_key.get_verifying_key().to_der()
            self.validator_id = validator_id_v4(public_der)
        except (AttributeError, TypeError, V4VoteError) as error:
            raise V4VoteStoreError("Invalid V4 validator configuration or key") from error
        if validator_public_keys.get(self.validator_id) != public_der:
            raise V4VoteStoreError("Local signing key is not in the V4 validator set")
        if type(validator_set_epoch) is not int or validator_set_epoch < 0:
            raise V4VoteStoreError("Validator-set epoch must be non-negative")
        self.path = str(Path(path))
        self.signing_key = signing_key
        self.validator_public_keys = dict(validator_public_keys)
        self.validator_set_epoch = validator_set_epoch
        self.public_der = public_der
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS v4_validator_votes (
                    height INTEGER NOT NULL,
                    phase TEXT NOT NULL,
                    validator_id TEXT NOT NULL,
                    round_number INTEGER NOT NULL,
                    block_hash TEXT NOT NULL,
                    parent_hash TEXT NOT NULL,
                    vote_json BLOB NOT NULL,
                    PRIMARY KEY (height, phase, validator_id)
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _decode_and_verify(self, raw_vote, *, height, phase, round_number,
                           block_hash, parent_hash):
        try:
            if not isinstance(raw_vote, (bytes, str)):
                raise V4VoteStoreError("Stored vote encoding is invalid")
            size = len(raw_vote) if isinstance(raw_vote, bytes) else len(raw_vote.encode("utf-8"))
            if size > MAX_VOTE_JSON_BYTES:
                raise V4VoteStoreError("Stored vote exceeds size limit")
            vote = json.loads(raw_vote)
            if not isinstance(vote, dict):
                raise V4VoteStoreError("Stored vote is not an object")
            verify_vote_v4(
                vote, self.validator_public_keys,
                expected_validator_set_epoch=self.validator_set_epoch,
            )
        except (TypeError, ValueError, V4VoteError) as error:
            if isinstance(error, V4VoteStoreError):
                raise
            raise V4VoteStoreError("Stored vote failed cryptographic recovery") from error
        if (vote.get("validator_id") != self.validator_id
                or vote.get("height") != height
                or vote.get("phase") != phase
                or vote.get("round") != round_number
                or vote.get("block_hash") != block_hash
                or vote.get("parent_hash") != parent_hash):
            raise V4VoteStoreError("Stored vote metadata does not match its journal key")
        return vote

    def _existing(self, db, *, height, phase, round_number,
                  block_hash, parent_hash):
        row = db.execute(
            "SELECT round_number, block_hash, parent_hash, vote_json "
            "FROM v4_validator_votes WHERE height=? AND phase=? AND validator_id=?",
            (height, phase, self.validator_id),
        ).fetchone()
        if row is None:
            return None
        old_round, old_block, old_parent, raw_vote = row
        vote = self._decode_and_verify(
            raw_vote, height=height, phase=phase, round_number=old_round,
            block_hash=old_block, parent_hash=old_parent,
        )
        if (old_round != round_number or old_block != block_hash
                or old_parent != parent_hash):
            raise V4VoteStoreError(
                "Conflicting V4 vote refused: a durable vote already exists for this height and phase"
            )
        return vote

    def sign_and_store_vote(self, *, height, round_number, phase,
                            block_hash, parent_hash):
        """Durably record a vote before returning it; conflicting votes fail closed."""
        try:
            # Validate target and validator membership before opening a write txn.
            proposed = create_vote_v4(
                self.signing_key, self.validator_public_keys,
                validator_set_epoch=self.validator_set_epoch,
                height=height, round_number=round_number, phase=phase,
                block_hash=block_hash, parent_hash=parent_hash,
            )
        except V4VoteError as error:
            raise V4VoteStoreError("Invalid V4 vote request") from error
        encoded = _canonical_json(proposed).encode("ascii")
        if len(encoded) > MAX_VOTE_JSON_BYTES:
            raise V4VoteStoreError("Vote record exceeds size limit")

        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            existing = self._existing(
                db, height=height, phase=phase, round_number=round_number,
                block_hash=block_hash, parent_hash=parent_hash,
            )
            if existing is not None:
                db.execute("COMMIT")
                return {"vote": existing, "created": False, "durable": True}
            db.execute(
                "INSERT INTO v4_validator_votes "
                "(height, phase, validator_id, round_number, block_hash, parent_hash, vote_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (height, phase, self.validator_id, round_number,
                 block_hash, parent_hash, encoded),
            )
            db.execute("COMMIT")
            return {"vote": proposed, "created": True, "durable": True}
        except V4VoteStoreError:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        except sqlite3.Error as error:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise V4VoteStoreError("Durable V4 vote transaction failed") from error
        finally:
            db.close()

    def list_verified_votes(self):
        """Recover and verify every row bound to this validator and set snapshot."""
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT height, phase, validator_id, round_number, block_hash, parent_hash, vote_json "
                "FROM v4_validator_votes ORDER BY height, phase"
            ).fetchall()
        except sqlite3.Error as error:
            raise V4VoteStoreError("Cannot read V4 vote journal") from error
        finally:
            db.close()
        recovered = []
        for height, phase, identity, round_number, block_hash, parent_hash, raw_vote in rows:
            if identity != self.validator_id:
                raise V4VoteStoreError("Journal contains a different validator identity")
            vote = self._decode_and_verify(
                raw_vote, height=height, phase=phase, round_number=round_number,
                block_hash=block_hash, parent_hash=parent_hash,
            )
            recovered.append(vote)
        return recovered

    def integrity_check(self):
        db = self._connect()
        try:
            result = db.execute("PRAGMA integrity_check").fetchone()[0]
        except sqlite3.Error as error:
            raise V4VoteStoreError("SQLite integrity check failed") from error
        finally:
            db.close()
        if result != "ok":
            raise V4VoteStoreError("SQLite integrity check failed")
        votes = self.list_verified_votes()
        return {
            "ok": True,
            "verified_votes": len(votes),
            "validator_set_hash": self.validator_set_hash,
            "rollback_protection": False,
        }
