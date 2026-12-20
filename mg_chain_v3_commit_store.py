"""Local SQLite V3 candidate commit store with atomic tip compare-and-swap.

This is a single-process/local test backend, not a public validator or a
rollback-resistant production database.
"""
import json
import sqlite3
from contextlib import closing

from mg_chain_genesis_v3 import (
    genesis_manifest_hash_v3, genesis_state_v3, validate_genesis_manifest_v3,
)
from mg_chain_consensus_votes_v3 import V3VoteError, validator_set_hash_v3
from mg_chain_v3_execution import state_root_v3
from mg_chain_v3_candidate_gate import (
    V3CandidateGateError, verify_v3_candidate_gate,
)


class V3CommitStoreError(ValueError):
    """V3 local commit or persisted-state validation failed."""


class V3SQLiteCommitStore:
    def __init__(self, path):
        if not isinstance(path, str) or not path:
            raise V3CommitStoreError("A database path is required")
        self.path = path
        self._initialize_schema()

    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize_schema(self):
        with closing(self._connect()) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS v3_head (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    genesis_hash TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    block_hash TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    state_root TEXT NOT NULL,
                    genesis_validator_set_epoch INTEGER,
                    genesis_validator_set_hash TEXT
                )
            """)
            columns = {
                row[1] for row in db.execute("PRAGMA table_info(v3_head)").fetchall()
            }
            if "genesis_validator_set_epoch" not in columns:
                db.execute(
                    "ALTER TABLE v3_head ADD COLUMN genesis_validator_set_epoch INTEGER"
                )
            if "genesis_validator_set_hash" not in columns:
                db.execute(
                    "ALTER TABLE v3_head ADD COLUMN genesis_validator_set_hash TEXT"
                )
            db.execute("""
                CREATE TABLE IF NOT EXISTS v3_blocks (
                    height INTEGER PRIMARY KEY,
                    block_hash TEXT NOT NULL UNIQUE,
                    parent_hash TEXT NOT NULL,
                    state_root TEXT NOT NULL,
                    block_json TEXT NOT NULL
                )
            """)

    def initialize_genesis(self, manifest):
        try:
            validate_genesis_manifest_v3(manifest)
            state = genesis_state_v3(manifest)
            root = state_root_v3(state)
            genesis_hash = genesis_manifest_hash_v3(manifest)
            genesis_validator_epoch = manifest["validator_set_epoch"]
            genesis_validator_hash = manifest["validator_set_hash"]
        except (ValueError, TypeError) as error:
            raise V3CommitStoreError("Invalid V3 genesis manifest") from error
        encoded = json.dumps(state, sort_keys=True, separators=(",", ":"))
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute(
                "SELECT genesis_hash, genesis_validator_set_epoch, "
                "genesis_validator_set_hash FROM v3_head WHERE singleton=1"
            ).fetchone()
            if current is not None:
                if current[0] != genesis_hash:
                    raise V3CommitStoreError("Database is initialized with another genesis")
                # Safely backfill metadata for databases created before the
                # genesis-validator anchor columns existed. The supplied
                # manifest hash must match the already-pinned genesis hash.
                if current[1] is None and current[2] is None:
                    db.execute(
                        "UPDATE v3_head SET genesis_validator_set_epoch=?, "
                        "genesis_validator_set_hash=? WHERE singleton=1",
                        (genesis_validator_epoch, genesis_validator_hash),
                    )
                elif (current[1] != genesis_validator_epoch
                      or current[2] != genesis_validator_hash):
                    raise V3CommitStoreError(
                        "Persisted V3 genesis validator anchor mismatch"
                    )
                db.commit()
                return self.read_head()
            db.execute(
                "INSERT INTO v3_head(singleton, genesis_hash, height, block_hash, "
                "state_json, state_root, genesis_validator_set_epoch, "
                "genesis_validator_set_hash) VALUES(1, ?, 0, ?, ?, ?, ?, ?)",
                (genesis_hash, genesis_hash, encoded, root,
                 genesis_validator_epoch, genesis_validator_hash),
            )
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return self.read_head()

    def read_head(self):
        db = self._connect()
        try:
            row = db.execute(
                "SELECT genesis_hash, height, block_hash, state_json, state_root, "
                "genesis_validator_set_epoch, genesis_validator_set_hash "
                "FROM v3_head WHERE singleton=1"
            ).fetchone()
            if row is None:
                raise V3CommitStoreError("V3 genesis has not been initialized")
            state = json.loads(row[3])
            actual_root = state_root_v3(state)
            if actual_root != row[4]:
                raise V3CommitStoreError("Persisted V3 state root mismatch")
            return {
                "genesis_hash": row[0], "height": row[1],
                "block_hash": row[2], "state": state,
                "state_root": actual_root,
                "genesis_validator_set_epoch": row[5],
                "genesis_validator_set_hash": row[6],
                "rollback_resistant": False, "finalized": False,
            }
        except (ValueError, TypeError, json.JSONDecodeError) as error:
            if isinstance(error, V3CommitStoreError):
                raise
            raise V3CommitStoreError("Persisted V3 state is malformed") from error
        finally:
            db.close()

    def commit_candidate(
        self, block, *, transition_journal, prevote_votes, precommit_votes,
        round_change_messages=None, trusted_initial_epoch,
        trusted_initial_validator_public_keys,
        expected_initial_validator_set_hash, expected_history_head_hash,
    ):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT genesis_hash, height, block_hash, state_json, state_root, "
                "genesis_validator_set_epoch, genesis_validator_set_hash "
                "FROM v3_head WHERE singleton=1"
            ).fetchone()
            if row is None:
                raise V3CommitStoreError("V3 genesis has not been initialized")

            # The transition journal's external trust anchor must be exactly
            # the validator set committed by this chain's Genesis manifest.
            if row[5] is None or row[6] is None:
                raise V3CommitStoreError(
                    "V3 genesis validator anchor metadata is missing"
                )
            try:
                supplied_initial_hash = validator_set_hash_v3(
                    trusted_initial_epoch, trusted_initial_validator_public_keys
                )
            except (V3VoteError, TypeError, ValueError) as error:
                raise V3CommitStoreError(
                    "Trusted initial validator set is invalid"
                ) from error
            if (trusted_initial_epoch != row[5]
                    or expected_initial_validator_set_hash != row[6]
                    or supplied_initial_hash != row[6]):
                raise V3CommitStoreError(
                    "Trusted initial validator anchor does not match V3 Genesis"
                )

            parent_state = json.loads(row[3])
            if state_root_v3(parent_state) != row[4]:
                raise V3CommitStoreError("Persisted V3 parent state root mismatch")
            expected_height = row[1] + 1
            expected_parent_hash = row[2]
            if (type(block.get("height")) is not int
                    or block["height"] != expected_height
                    or block.get("parent_hash") != expected_parent_hash):
                raise V3CommitStoreError("Candidate does not extend the current V3 tip")
            try:
                candidate = verify_v3_candidate_gate(
                    block, parent_state,
                    expected_height=expected_height,
                    expected_parent_hash=expected_parent_hash,
                    transition_journal=transition_journal,
                    prevote_votes=prevote_votes,
                    precommit_votes=precommit_votes,
                    round_change_messages=round_change_messages,
                    trusted_initial_epoch=trusted_initial_epoch,
                    trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
                    expected_initial_validator_set_hash=expected_initial_validator_set_hash,
                    expected_history_head_hash=expected_history_head_hash,
                )
            except V3CandidateGateError as error:
                raise V3CommitStoreError("V3 candidate verification failed") from error
            new_state = candidate["execution"]["state"]
            new_root = state_root_v3(new_state)
            if new_root != candidate["state_root"]:
                raise V3CommitStoreError("Candidate execution state root mismatch")
            block_json = json.dumps(block, sort_keys=True, separators=(",", ":"))
            state_json = json.dumps(new_state, sort_keys=True, separators=(",", ":"))
            db.execute(
                "INSERT INTO v3_blocks(height, block_hash, parent_hash, state_root, block_json) "
                "VALUES(?, ?, ?, ?, ?)",
                (block["height"], block["block_hash"], block["parent_hash"],
                 new_root, block_json),
            )
            updated = db.execute(
                "UPDATE v3_head SET height=?, block_hash=?, state_json=?, state_root=? "
                "WHERE singleton=1 AND height=? AND block_hash=?",
                (block["height"], block["block_hash"], state_json, new_root,
                 row[1], row[2]),
            )
            if updated.rowcount != 1:
                raise V3CommitStoreError("V3 tip changed during candidate commit")
            db.commit()
            return {
                "valid": True, "height": block["height"],
                "block_hash": block["block_hash"], "state_root": new_root,
                "local_committed": True, "finalized": False,
                "public_network": False, "rollback_resistant": False,
            }
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def get_block(self, height):
        db = self._connect()
        try:
            row = db.execute(
                "SELECT block_json FROM v3_blocks WHERE height=?", (height,)
            ).fetchone()
            return None if row is None else json.loads(row[0])
        finally:
            db.close()
