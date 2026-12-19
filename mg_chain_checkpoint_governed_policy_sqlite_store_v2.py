"""Transactional local SQLite store for governed V2 witness-policy history.

This reference store atomically persists each signed policy record, its governance
approvals, the current policy snapshot, and the local head. It is not an
independent trust anchor and is not rollback-resistant.
"""
import base64
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from mg_chain_checkpoint_governed_policy_update_v2 import (
    V2GovernedPolicyUpdateError,
    validate_governed_witness_policy_update_v2,
)
from mg_chain_checkpoint_witness_policy_history_v2 import (
    witness_policy_history_record_hash_v2,
)


class V2GovernedPolicyStoreError(ValueError):
    """A governed policy store operation failed closed."""


class V2SQLiteGovernedPolicyStore:
    """File-backed SQLite reference store with atomic policy successor writes.

    Trust keys and the independently retained head pin are always supplied by
    the caller. The database stores evidence but does not authenticate its own
    head against rollback or prove independent operator custody.
    """

    def __init__(self, database_path, *, expected_chain_id, expected_genesis_hash):
        self.database_path = str(database_path)
        if self.database_path == ":memory:":
            raise ValueError("A file-backed SQLite database path is required")
        self.expected_chain_id = expected_chain_id
        self.expected_genesis_hash = expected_genesis_hash
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(
            self.database_path, timeout=10, isolation_level=None,
        )
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @staticmethod
    def _pack_json_value(value):
        if isinstance(value, bytes):
            return {"$mg_chain_bytes_b64": base64.b64encode(value).decode("ascii")}
        if isinstance(value, dict):
            return {key: V2SQLiteGovernedPolicyStore._pack_json_value(item)
                    for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [V2SQLiteGovernedPolicyStore._pack_json_value(item) for item in value]
        return value

    @staticmethod
    def _unpack_json_value(value):
        if isinstance(value, dict):
            if set(value) == {"$mg_chain_bytes_b64"}:
                encoded = value["$mg_chain_bytes_b64"]
                if not isinstance(encoded, str):
                    raise V2GovernedPolicyStoreError("Stored byte field is malformed")
                try:
                    return base64.b64decode(encoded, validate=True)
                except (ValueError, TypeError) as error:
                    raise V2GovernedPolicyStoreError("Stored byte field is malformed") from error
            return {key: V2SQLiteGovernedPolicyStore._unpack_json_value(item)
                    for key, item in value.items()}
        if isinstance(value, list):
            return [V2SQLiteGovernedPolicyStore._unpack_json_value(item) for item in value]
        return value

    @staticmethod
    def _json_bytes(value):
        try:
            packed = V2SQLiteGovernedPolicyStore._pack_json_value(value)
            return json.dumps(
                packed, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False,
            ).encode("ascii")
        except (TypeError, ValueError, RecursionError) as error:
            raise V2GovernedPolicyStoreError("Store data is not canonical JSON") from error

    @staticmethod
    def _raw_bytes(raw):
        if isinstance(raw, str):
            return raw.encode("utf-8")
        if isinstance(raw, bytes):
            return raw
        raise V2GovernedPolicyStoreError("Signed policy envelope must be bytes or text")

    @staticmethod
    def _json_value(raw):
        try:
            return V2SQLiteGovernedPolicyStore._unpack_json_value(json.loads(bytes(raw).decode("utf-8")) )
        except (TypeError, ValueError, UnicodeDecodeError) as error:
            raise V2GovernedPolicyStoreError("Stored policy data is malformed") from error

    def _initialize(self):
        try:
            with closing(self._connect()) as connection:
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS governed_policy_history (
                        policy_sequence INTEGER PRIMARY KEY CHECK(policy_sequence >= 0),
                        record_hash TEXT NOT NULL UNIQUE,
                        signed_envelope BLOB NOT NULL,
                        governance_approvals BLOB NOT NULL,
                        policy_snapshot BLOB
                    )
                """)
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS governed_policy_head (
                        singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                        policy_sequence INTEGER NOT NULL,
                        record_hash TEXT NOT NULL
                    )
                """)
                connection.execute("""
                    CREATE TRIGGER IF NOT EXISTS governed_policy_history_no_update
                    BEFORE UPDATE ON governed_policy_history
                    BEGIN SELECT RAISE(ABORT, 'governed policy history is append-only'); END
                """)
                connection.execute("""
                    CREATE TRIGGER IF NOT EXISTS governed_policy_history_no_delete
                    BEFORE DELETE ON governed_policy_history
                    BEGIN SELECT RAISE(ABORT, 'governed policy history is append-only'); END
                """)
        except sqlite3.Error as error:
            raise V2GovernedPolicyStoreError("Could not initialize governed policy store") from error

    def initialize(
        self, signed_history, current_policy, trusted_policy_head,
        governance_approvals_by_sequence, trusted_policy_authority_public_keys,
        pinned_governance_public_keys, governance_policy,
    ):
        """Install an already verified history once; bootstrap remains out-of-band."""
        from mg_chain_checkpoint_governed_policy_history_v2 import (
            verify_governed_witness_policy_history_v2,
        )
        try:
            verified = verify_governed_witness_policy_history_v2(
                signed_history, trusted_policy_authority_public_keys,
                current_policy, trusted_policy_head,
                governance_approvals_by_sequence, pinned_governance_public_keys,
                governance_policy, expected_chain_id=self.expected_chain_id,
                expected_genesis_hash=self.expected_genesis_hash,
            )
        except Exception as error:
            raise V2GovernedPolicyStoreError(
                "Initial governed policy history did not verify"
            ) from error

        if not isinstance(signed_history, (list, tuple)) or not signed_history:
            raise V2GovernedPolicyStoreError("Initial signed policy history is required")
        try:
            with closing(self._connect()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                count = connection.execute(
                    "SELECT COUNT(*) FROM governed_policy_history"
                ).fetchone()[0]
                if count:
                    row = connection.execute(
                        "SELECT policy_sequence, record_hash FROM governed_policy_head WHERE singleton=1"
                    ).fetchone()
                    connection.rollback()
                    if row == (verified["policy_sequence"], verified["record_hash"]):
                        return {"status": "ALREADY_INITIALIZED", "policy_sequence": row[0]}
                    raise V2GovernedPolicyStoreError("Store is already initialized with another head")

                for sequence, envelope in enumerate(signed_history):
                    record = self._decode_record(envelope)
                    record_hash = witness_policy_history_record_hash_v2(
                        record, expected_chain_id=self.expected_chain_id,
                        expected_genesis_hash=self.expected_genesis_hash,
                    )
                    approvals = governance_approvals_by_sequence.get(sequence, [])
                    if sequence == verified["policy_sequence"]:
                        policy_snapshot = self._json_bytes(current_policy)
                    else:
                        policy_snapshot = None
                    connection.execute(
                        "INSERT INTO governed_policy_history VALUES (?, ?, ?, ?, ?)",
                        (sequence, record_hash, self._raw_bytes(envelope),
                         self._json_bytes(list(approvals)), policy_snapshot),
                    )
                connection.execute(
                    "INSERT INTO governed_policy_head VALUES (1, ?, ?)",
                    (verified["policy_sequence"], verified["record_hash"]),
                )
                connection.commit()
                return {
                    "status": "INITIALIZED",
                    "policy_sequence": verified["policy_sequence"],
                    "record_hash": verified["record_hash"],
                    "rollback_resistant": False,
                    "finalized": False,
                }
        except V2GovernedPolicyStoreError:
            raise
        except (sqlite3.Error, TypeError, ValueError) as error:
            raise V2GovernedPolicyStoreError("Atomic policy-store initialization failed") from error

    @staticmethod
    def _decode_record(envelope):
        try:
            value = json.loads(V2SQLiteGovernedPolicyStore._raw_bytes(envelope).decode("utf-8"))
            record = value["record"]
            if not isinstance(record, dict):
                raise ValueError("record is not an object")
            return record
        except (TypeError, ValueError, KeyError, UnicodeDecodeError) as error:
            raise V2GovernedPolicyStoreError("Signed policy envelope is malformed") from error

    def read_state(self):
        """Read a consistent local snapshot; caller must separately authenticate the head."""
        try:
            with closing(self._connect()) as connection:
                connection.execute("BEGIN")
                rows = connection.execute(
                    "SELECT policy_sequence, record_hash, signed_envelope, "
                    "governance_approvals, policy_snapshot "
                    "FROM governed_policy_history ORDER BY policy_sequence"
                ).fetchall()
                head = connection.execute(
                    "SELECT policy_sequence, record_hash FROM governed_policy_head "
                    "WHERE singleton=1"
                ).fetchone()
                connection.commit()
            if not rows or head is None:
                raise V2GovernedPolicyStoreError("Governed policy store is not initialized")
            history = [self._raw_bytes(row[2]) for row in rows]
            approvals = {
                row[0]: self._json_value(row[3]) for row in rows if row[0] > 0
            }
            snapshots = [row[4] for row in rows if row[4] is not None]
            if len(snapshots) != 1 or rows[-1][4] is None:
                raise V2GovernedPolicyStoreError("Current policy snapshot is missing or misplaced")
            return {
                "signed_history": history,
                "governance_approvals_by_sequence": approvals,
                "current_policy": self._json_value(rows[-1][4]),
                "trusted_policy_head": {
                    "policy_sequence": head[0], "record_hash": head[1],
                },
                "record_count": len(rows),
                "rollback_resistant": False,
            }
        except V2GovernedPolicyStoreError:
            raise
        except sqlite3.Error as error:
            raise V2GovernedPolicyStoreError("Could not read governed policy store") from error

    def append_update(
        self, *, trusted_policy_head, candidate_signed_envelope, proposed_policy,
        candidate_governance_approvals, trusted_policy_authority_public_keys,
        pinned_governance_public_keys, governance_policy,
    ):
        """Verify and append exactly one successor in one SQLite transaction."""
        try:
            with closing(self._connect()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                rows = connection.execute(
                    "SELECT policy_sequence, record_hash, signed_envelope, "
                    "governance_approvals, policy_snapshot "
                    "FROM governed_policy_history ORDER BY policy_sequence"
                ).fetchall()
                local_head = connection.execute(
                    "SELECT policy_sequence, record_hash FROM governed_policy_head "
                    "WHERE singleton=1"
                ).fetchone()
                if not rows or local_head is None:
                    raise V2GovernedPolicyStoreError("Governed policy store is not initialized")
                expected_head = {
                    "policy_sequence": local_head[0], "record_hash": local_head[1],
                }
                if trusted_policy_head != expected_head:
                    raise V2GovernedPolicyStoreError(
                        "External trusted head does not match the current local head"
                    )
                history = [bytes(row[2]) for row in rows]
                prior_approvals = {
                    row[0]: self._json_value(row[3]) for row in rows if row[0] > 0
                }
                current_policy = self._json_value(rows[-1][4])
                try:
                    accepted = validate_governed_witness_policy_update_v2(
                        history, trusted_policy_head, current_policy,
                        candidate_signed_envelope, proposed_policy,
                        prior_approvals, candidate_governance_approvals,
                        trusted_policy_authority_public_keys,
                        pinned_governance_public_keys, governance_policy,
                        expected_chain_id=self.expected_chain_id,
                        expected_genesis_hash=self.expected_genesis_hash,
                    )
                except V2GovernedPolicyUpdateError as error:
                    raise V2GovernedPolicyStoreError(
                        "Governed policy update was rejected before persistence"
                    ) from error

                self._decode_record(candidate_signed_envelope)
                sequence = accepted["policy_sequence"]
                record_hash = accepted["record_hash"]
                connection.execute(
                    "INSERT INTO governed_policy_history VALUES (?, ?, ?, ?, ?)",
                    (sequence, record_hash, self._raw_bytes(candidate_signed_envelope),
                     self._json_bytes(list(candidate_governance_approvals)),
                     self._json_bytes(proposed_policy)),
                )
                changed = connection.execute(
                    "UPDATE governed_policy_head SET policy_sequence=?, record_hash=? "
                    "WHERE singleton=1 AND policy_sequence=? AND record_hash=?",
                    (sequence, record_hash, trusted_policy_head["policy_sequence"],
                     trusted_policy_head["record_hash"]),
                ).rowcount
                if changed != 1:
                    raise V2GovernedPolicyStoreError("Local policy head compare-and-swap failed")
                connection.commit()
                return {
                    "status": "APPENDED",
                    "policy_sequence": sequence,
                    "record_hash": record_hash,
                    "policy_hash": accepted["policy_hash"],
                    "history_verified": True,
                    "governance_approvals_verified": True,
                    "atomic_local_persistence": True,
                    "rollback_resistant": False,
                    "finalized": False,
                }
        except V2GovernedPolicyStoreError:
            raise
        except sqlite3.Error as error:
            raise V2GovernedPolicyStoreError("Atomic governed policy append failed") from error
