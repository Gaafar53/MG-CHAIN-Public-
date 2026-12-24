"""Durable V4 candidate journal; recovery re-executes, never commits/finalizes.

Every save is checked against an explicit candidate Genesis manifest and
PREVOTE/PRECOMMIT evidence. Recovery requires caller-supplied trusted genesis
and validator-set anchors. Stored rows remain untrusted until revalidated.
"""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from mg_chain_consensus_votes_v4 import validator_set_hash_v4
from mg_chain_genesis_v4 import V4GenesisError, genesis_hash_v4
from mg_chain_pipeline_v4 import (
    V4PipelineError, stage_certified_block_v4,
    stage_certified_genesis_child_block_v4,
)
from mg_chain_state_v4 import V4StateError, state_root_v4, validate_state_v4

MAX_RECORD_BYTES = 16 * 1024 * 1024


class V4CandidateStoreError(ValueError):
    """Invalid V4 candidate journal or failed recovery validation."""


def _canonical_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V4CandidateStoreError("Candidate is not canonical JSON data") from error


class V4CandidateStore:
    """SQLite-backed, non-canonical V4 candidate journal."""

    def __init__(self, path):
        if str(path) == ":memory:":
            raise V4CandidateStoreError("A durable database path is required")
        self.path = str(Path(path))
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS v4_candidates (
                    block_hash TEXT PRIMARY KEY,
                    height INTEGER NOT NULL,
                    parent_hash TEXT NOT NULL,
                    genesis_hash TEXT NOT NULL,
                    validator_set_epoch INTEGER NOT NULL,
                    validator_set_hash TEXT NOT NULL,
                    round_number INTEGER NOT NULL,
                    state_root TEXT NOT NULL,
                    block_json BLOB NOT NULL,
                    state_json BLOB NOT NULL,
                    prevotes_json BLOB NOT NULL,
                    precommits_json BLOB NOT NULL,
                    parent_state_json BLOB,
                    parent_state_root TEXT
                )
            """)
            columns = {row[1] for row in db.execute(
                "PRAGMA table_info(v4_candidates)").fetchall()}
            if "parent_state_json" not in columns:
                db.execute("ALTER TABLE v4_candidates ADD COLUMN parent_state_json BLOB")
            if "parent_state_root" not in columns:
                db.execute("ALTER TABLE v4_candidates ADD COLUMN parent_state_root TEXT")
            db.execute("CREATE INDEX IF NOT EXISTS v4_candidates_height_idx "
                       "ON v4_candidates(height)")

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def _encode(value):
        return _canonical_bytes(value)

    def save_candidate(self, manifest, block, prevotes, precommits,
                       validator_public_keys, *, validator_set_epoch,
                       round_number):
        """Validate and durably store an unfinalized candidate and its evidence."""
        try:
            staged = stage_certified_genesis_child_block_v4(
                manifest, block, prevotes, precommits, validator_public_keys,
                validator_set_epoch=validator_set_epoch,
                round_number=round_number,
            )
            candidate_genesis_hash = genesis_hash_v4(manifest)
            set_hash = validator_set_hash_v4(
                validator_set_epoch, validator_public_keys)
        except (V4PipelineError, V4GenesisError, ValueError, TypeError) as error:
            raise V4CandidateStoreError("V4 candidate failed validation before storage") from error

        encoded = {
            "block": self._encode(block),
            "state": self._encode(staged["candidate_state"]),
            "prevotes": self._encode(prevotes),
            "precommits": self._encode(precommits),
        }
        if sum(map(len, encoded.values())) > MAX_RECORD_BYTES:
            raise V4CandidateStoreError("V4 candidate record exceeds size limit")

        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO v4_candidates "
                "(block_hash,height,parent_hash,genesis_hash,validator_set_epoch,"
                "validator_set_hash,round_number,state_root,block_json,state_json,"
                "prevotes_json,precommits_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (staged["block_hash"], staged["height"], staged["parent_hash"],
                 candidate_genesis_hash, validator_set_epoch, set_hash,
                 round_number, staged["candidate_state_root"],
                 encoded["block"], encoded["state"], encoded["prevotes"],
                 encoded["precommits"]),
            )
            db.execute("COMMIT")
        except sqlite3.IntegrityError as error:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise V4CandidateStoreError("V4 candidate block hash already exists") from error
        except sqlite3.Error as error:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise V4CandidateStoreError("V4 candidate storage transaction failed") from error
        finally:
            db.close()
        return {
            "stored": True,
            "block_hash": staged["block_hash"],
            "height": staged["height"],
            "state_root": staged["candidate_state_root"],
            "committed": False,
            "finalized": False,
            "canonical_chain_changed": False,
        }

    def save_candidate_extension(
        self, trusted_genesis_manifest, block, parent_state, prevotes,
        precommits, validator_public_keys, *, expected_height,
        expected_parent_hash, validator_set_epoch, round_number,
    ):
        """Store a non-canonical extension after caller-anchored parent validation.

        The caller must establish that the supplied parent state belongs to the
        supplied parent hash; this store cannot establish ancestry on its own.
        """
        try:
            if type(expected_height) is not int or expected_height < 2:
                raise V4CandidateStoreError("Extension height must be at least 2")
            validate_state_v4(parent_state)
            staged = stage_certified_block_v4(
                block, parent_state, prevotes, precommits,
                validator_public_keys, expected_height=expected_height,
                expected_parent_hash=expected_parent_hash,
                validator_set_epoch=validator_set_epoch,
                round_number=round_number,
            )
            candidate_genesis_hash = genesis_hash_v4(trusted_genesis_manifest)
            set_hash = validator_set_hash_v4(
                validator_set_epoch, validator_public_keys)
            parent_root = state_root_v4(parent_state)
        except (V4PipelineError, V4GenesisError, V4StateError,
                ValueError, TypeError) as error:
            raise V4CandidateStoreError(
                "V4 candidate extension failed validation before storage") from error

        encoded = {
            "block": self._encode(block),
            "state": self._encode(staged["candidate_state"]),
            "prevotes": self._encode(prevotes),
            "precommits": self._encode(precommits),
            "parent_state": self._encode(parent_state),
        }
        if sum(map(len, encoded.values())) > MAX_RECORD_BYTES:
            raise V4CandidateStoreError("V4 candidate record exceeds size limit")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO v4_candidates "
                "(block_hash,height,parent_hash,genesis_hash,validator_set_epoch,"
                "validator_set_hash,round_number,state_root,block_json,state_json,"
                "prevotes_json,precommits_json,parent_state_json,parent_state_root) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (staged["block_hash"], staged["height"], staged["parent_hash"],
                 candidate_genesis_hash, validator_set_epoch, set_hash,
                 round_number, staged["candidate_state_root"], encoded["block"],
                 encoded["state"], encoded["prevotes"], encoded["precommits"],
                 encoded["parent_state"], parent_root),
            )
            db.execute("COMMIT")
        except sqlite3.IntegrityError as error:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise V4CandidateStoreError("V4 candidate block hash already exists") from error
        except sqlite3.Error as error:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise V4CandidateStoreError("V4 candidate storage transaction failed") from error
        finally:
            db.close()
        return {
            "stored": True, "block_hash": staged["block_hash"],
            "height": staged["height"], "state_root": staged["candidate_state_root"],
            "parent_state_root": parent_root, "committed": False,
            "finalized": False, "canonical_chain_changed": False,
        }

    def _load_row(self, block_hash):
        db = self._connect()
        try:
            row = db.execute(
                "SELECT height,parent_hash,genesis_hash,validator_set_epoch,"
                "validator_set_hash,round_number,state_root,block_json,state_json,"
                "prevotes_json,precommits_json,parent_state_json,parent_state_root "
                "FROM v4_candidates WHERE block_hash=?",
                (block_hash,),
            ).fetchone()
        except sqlite3.Error as error:
            raise V4CandidateStoreError("Cannot read V4 candidate journal") from error
        finally:
            db.close()
        if row is None:
            return None
        blobs = list(row[7:11])
        if row[11] is not None:
            blobs.append(row[11])
        total_size = sum(len(item) if isinstance(item, bytes)
                         else len(str(item).encode("utf-8")) for item in blobs)
        if total_size > MAX_RECORD_BYTES:
            raise V4CandidateStoreError("Stored V4 candidate exceeds size limit")
        try:
            values = [json.loads(item) for item in row[7:11]]
            parent_state = json.loads(row[11]) if row[11] is not None else None
        except (TypeError, ValueError) as error:
            raise V4CandidateStoreError("Stored V4 candidate JSON is malformed") from error
        block, state, prevotes, precommits = values
        if (not isinstance(block, dict) or not isinstance(state, dict)
                or not isinstance(prevotes, list) or not isinstance(precommits, list)):
            raise V4CandidateStoreError("Stored V4 candidate record has invalid shape")
        return {
            "height": row[0], "parent_hash": row[1], "genesis_hash": row[2],
            "validator_set_epoch": row[3], "validator_set_hash": row[4],
            "round_number": row[5], "state_root": row[6],
            "block": block, "state": state,
            "prevotes": prevotes, "precommits": precommits,
            "parent_state": parent_state, "parent_state_root": row[12],
        }

    def verify_recovered_candidate(
        self, block_hash, *, trusted_genesis_manifest,
        expected_genesis_hash, validator_public_keys,
        expected_validator_set_epoch, expected_round_number,
    ):
        """Revalidate all bytes and re-execute using caller-supplied trust anchors."""
        row = self._load_row(block_hash)
        if row is None:
            return None
        try:
            trusted_hash = genesis_hash_v4(trusted_genesis_manifest)
            set_hash = validator_set_hash_v4(
                expected_validator_set_epoch, validator_public_keys)
        except (V4GenesisError, ValueError, TypeError) as error:
            raise V4CandidateStoreError("Trusted V4 recovery anchors are invalid") from error
        if (trusted_hash != expected_genesis_hash
                or row["genesis_hash"] != expected_genesis_hash):
            raise V4CandidateStoreError("V4 recovery Genesis anchor mismatch")
        if (row["validator_set_epoch"] != expected_validator_set_epoch
                or row["validator_set_hash"] != set_hash
                or row["round_number"] != expected_round_number):
            raise V4CandidateStoreError("V4 recovery validator-set or round anchor mismatch")
        if (row["height"] != 1 or row["parent_hash"] != expected_genesis_hash
                or row["block"].get("block_hash") != block_hash
                or row["block"].get("height") != row["height"]
                or row["block"].get("parent_hash") != row["parent_hash"]):
            raise V4CandidateStoreError("Recovered V4 block metadata mismatch")
        try:
            staged = stage_certified_genesis_child_block_v4(
                trusted_genesis_manifest, row["block"], row["prevotes"],
                row["precommits"], validator_public_keys,
                validator_set_epoch=expected_validator_set_epoch,
                round_number=expected_round_number,
            )
        except V4PipelineError as error:
            raise V4CandidateStoreError("Recovered V4 candidate failed full revalidation") from error
        if (staged["block_hash"] != block_hash
                or staged["candidate_state_root"] != row["state_root"]
                or staged["candidate_state"] != row["state"]):
            raise V4CandidateStoreError("Recovered V4 state differs from deterministic re-execution")
        return {
            "valid": True,
            "block_hash": block_hash,
            "height": staged["height"],
            "state_root": staged["candidate_state_root"],
            "genesis_hash": expected_genesis_hash,
            "validator_set_hash": set_hash,
            "prevote_quorum_verified": True,
            "precommit_quorum_verified": True,
            "state_reexecution_verified": True,
            "committed": False,
            "finalized": False,
            "canonical_chain_changed": False,
        }

    def verify_recovered_extension(
        self, block_hash, *, trusted_genesis_manifest, expected_genesis_hash,
        trusted_parent_state, expected_parent_hash, expected_height,
        validator_public_keys, expected_validator_set_epoch,
        expected_round_number,
    ):
        """Re-execute an extension using caller-supplied parent/Genesis anchors.

        The caller is responsible for verifying the ancestry that binds the
        trusted parent state to expected_parent_hash before invoking recovery.
        """
        row = self._load_row(block_hash)
        if row is None:
            return None
        try:
            trusted_hash = genesis_hash_v4(trusted_genesis_manifest)
            set_hash = validator_set_hash_v4(
                expected_validator_set_epoch, validator_public_keys)
            validate_state_v4(trusted_parent_state)
            parent_root = state_root_v4(trusted_parent_state)
        except (V4GenesisError, V4StateError, ValueError, TypeError) as error:
            raise V4CandidateStoreError("Trusted V4 extension anchors are invalid") from error
        if trusted_hash != expected_genesis_hash or row["genesis_hash"] != expected_genesis_hash:
            raise V4CandidateStoreError("V4 recovery Genesis anchor mismatch")
        if (row["height"] != expected_height or expected_height < 2
                or row["parent_hash"] != expected_parent_hash
                or row["block"].get("block_hash") != block_hash
                or row["block"].get("height") != expected_height
                or row["block"].get("parent_hash") != expected_parent_hash):
            raise V4CandidateStoreError("Recovered V4 extension parent/height mismatch")
        if (row["validator_set_epoch"] != expected_validator_set_epoch
                or row["validator_set_hash"] != set_hash
                or row["round_number"] != expected_round_number):
            raise V4CandidateStoreError("V4 recovery validator-set or round anchor mismatch")
        if (row["parent_state"] is None
                or row["parent_state"] != trusted_parent_state
                or row["parent_state_root"] != parent_root):
            raise V4CandidateStoreError("V4 recovery requires the matching trusted parent state")
        try:
            staged = stage_certified_block_v4(
                row["block"], trusted_parent_state, row["prevotes"],
                row["precommits"], validator_public_keys,
                expected_height=expected_height,
                expected_parent_hash=expected_parent_hash,
                validator_set_epoch=expected_validator_set_epoch,
                round_number=expected_round_number,
            )
        except V4PipelineError as error:
            raise V4CandidateStoreError(
                "Recovered V4 extension failed full revalidation") from error
        if (staged["block_hash"] != block_hash
                or staged["candidate_state_root"] != row["state_root"]
                or staged["candidate_state"] != row["state"]):
            raise V4CandidateStoreError(
                "Recovered V4 state differs from deterministic re-execution")
        return {
            "valid": True, "block_hash": block_hash,
            "height": staged["height"],
            "state_root": staged["candidate_state_root"],
            "parent_state_root": parent_root,
            "genesis_hash": expected_genesis_hash,
            "validator_set_hash": set_hash,
            "prevote_quorum_verified": True,
            "precommit_quorum_verified": True,
            "state_reexecution_verified": True,
            "committed": False, "finalized": False,
            "canonical_chain_changed": False,
        }

    def list_candidates(self, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise V4CandidateStoreError("Limit must be an integer from 1 to 1000")
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT block_hash,height,state_root FROM v4_candidates "
                "ORDER BY height,block_hash LIMIT ?", (limit,),
            ).fetchall()
        except sqlite3.Error as error:
            raise V4CandidateStoreError("Cannot list V4 candidates") from error
        finally:
            db.close()
        return [
            {"block_hash": row[0], "height": row[1], "state_root": row[2]}
            for row in rows
        ]

    def integrity_check(self):
        db = self._connect()
        try:
            result = db.execute("PRAGMA integrity_check").fetchone()[0]
        except sqlite3.Error as error:
            raise V4CandidateStoreError("SQLite integrity check failed") from error
        finally:
            db.close()
        if result != "ok":
            raise V4CandidateStoreError("SQLite integrity check failed")
        return {"ok": True, "canonical_chain_changed": False}
