"""Local SQLite reference backend for V2 signed checkpoints.

This is a development/test adapter only. SQLite triggers and transactions
provide local append semantics, not independent anti-rollback protection.
The signing key is injected by the caller and is never serialized here.
"""
import base64
from contextlib import closing
import hashlib
import json
import sqlite3
from pathlib import Path

from mg_chain_checkpoint_auth_v2 import (
    ENVELOPE_DOMAIN_V2,
    ENVELOPE_VERSION_V2,
    verify_checkpoint_envelope_v2,
)
from mg_chain_checkpoint_record_v2 import (
    V2CheckpointRecordError,
    canonical_checkpoint_record_bytes_v2,
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
    validate_checkpoint_successor_v2,
)
from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError
from mg_chain_crypto import util


class V2SQLiteSignedCheckpointBackend:
    """Append-only SQLite reference backend; never treat as rollback-resistant.

    Args:
        database_path: local SQLite database path.
        signing_key: caller-owned P-256 signing-key object. It is not persisted.
        expected_chain_id: chain identity pinned by the caller.
        expected_genesis_hash: genesis identity pinned by the caller.
    """

    def __init__(
        self, database_path, signing_key, *,
        expected_chain_id, expected_genesis_hash,
    ):
        if signing_key is None:
            raise V2CheckpointProviderError("Caller-supplied signing key is required")
        self.database_path = str(database_path)
        if self.database_path == ":memory:":
            raise ValueError("A file-backed SQLite path is required for this multi-connection backend")
        self._signer = signing_key
        self._public_der = signing_key.get_verifying_key().to_der()
        self._key_id = hashlib.sha256(self._public_der).hexdigest()
        self._trusted_keys = {self._key_id: self._public_der}
        self._chain_id = expected_chain_id
        self._genesis_hash = expected_genesis_hash
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(
            self.database_path, timeout=10, isolation_level=None,
        )
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self):
        try:
            with closing(self._connect()) as connection:
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS checkpoint_records (
                        sequence INTEGER PRIMARY KEY CHECK(sequence >= 0),
                        record_hash TEXT NOT NULL UNIQUE,
                        envelope BLOB NOT NULL
                    )
                """)
                connection.execute("""
                    CREATE TRIGGER IF NOT EXISTS checkpoint_records_no_update
                    BEFORE UPDATE ON checkpoint_records
                    BEGIN SELECT RAISE(ABORT, 'checkpoint history is append-only'); END
                """)
                connection.execute("""
                    CREATE TRIGGER IF NOT EXISTS checkpoint_records_no_delete
                    BEFORE DELETE ON checkpoint_records
                    BEGIN SELECT RAISE(ABORT, 'checkpoint history is append-only'); END
                """)
        except sqlite3.Error as error:
            raise V2CheckpointProviderError(
                "Could not initialize local SQLite checkpoint store"
            ) from error

    @staticmethod
    def _canonical_json(value):
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")

    def _sign_record(self, record):
        body = {
            "envelope_version": ENVELOPE_VERSION_V2,
            "key_id": self._key_id,
            "record": record,
        }
        signature = self._signer.sign(
            ENVELOPE_DOMAIN_V2 + self._canonical_json(body),
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        return self._canonical_json(dict(
            body, signature=base64.b64encode(signature).decode("ascii")
        ))

    def read_current_signed(self):
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT envelope FROM checkpoint_records "
                    "ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
            return None if row is None else bytes(row[0])
        except sqlite3.Error as error:
            raise V2CheckpointProviderError(
                "Could not read local SQLite checkpoint tip"
            ) from error

    def read_history_signed(self):
        try:
            with self._connect() as connection:
                rows = connection.execute(
                    "SELECT envelope FROM checkpoint_records ORDER BY sequence ASC"
                ).fetchall()
            return [bytes(row[0]) for row in rows]
        except sqlite3.Error as error:
            raise V2CheckpointProviderError(
                "Could not read local SQLite checkpoint history"
            ) from error

    def compare_and_append_signed(
        self, *, expected_sequence, expected_record_hash, next_record_bytes,
    ):
        try:
            candidate = parse_checkpoint_record_json_v2(
                next_record_bytes, expected_chain_id=self._chain_id,
                expected_genesis_hash=self._genesis_hash,
            )
            envelope = self._sign_record(candidate)
            # Verify our own output before attempting persistence.
            verified = verify_checkpoint_envelope_v2(
                envelope, self._trusted_keys,
                expected_chain_id=self._chain_id,
                expected_genesis_hash=self._genesis_hash,
            )
            if verified["record"] != candidate:
                raise V2CheckpointProviderError(
                    "Local signer produced a mismatched checkpoint envelope"
                )

            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT sequence, record_hash FROM checkpoint_records "
                    "ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                if row is None:
                    if expected_sequence is not None or expected_record_hash is not None:
                        connection.rollback()
                        return None
                    if candidate["sequence"] != 0 or candidate["height"] != 0:
                        connection.rollback()
                        raise V2CheckpointRecordError(
                            "Empty local provider accepts only the bootstrap record"
                        )
                else:
                    current_sequence, current_hash = row
                    if (expected_sequence != current_sequence
                            or expected_record_hash != current_hash):
                        connection.rollback()
                        return None
                    current_row = connection.execute(
                        "SELECT envelope FROM checkpoint_records WHERE sequence = ?",
                        (current_sequence,),
                    ).fetchone()
                    current = verify_checkpoint_envelope_v2(
                        bytes(current_row[0]), self._trusted_keys,
                        expected_chain_id=self._chain_id,
                        expected_genesis_hash=self._genesis_hash,
                    )["record"]
                    successor = validate_checkpoint_successor_v2(
                        current, candidate, expected_chain_id=self._chain_id,
                        expected_genesis_hash=self._genesis_hash,
                    )
                    if successor["height"] != current["height"] + 1:
                        connection.rollback()
                        raise V2CheckpointRecordError(
                            "Local checkpoint must advance exactly one block height"
                        )

                record_hash = checkpoint_record_hash_v2(
                    candidate, expected_chain_id=self._chain_id,
                    expected_genesis_hash=self._genesis_hash,
                )
                connection.execute(
                    "INSERT INTO checkpoint_records(sequence, record_hash, envelope) "
                    "VALUES (?, ?, ?)",
                    (candidate["sequence"], record_hash, envelope),
                )
                connection.commit()
                return envelope
        except (V2CheckpointRecordError, V2CheckpointProviderError):
            raise
        except (sqlite3.Error, ValueError, TypeError) as error:
            raise V2CheckpointProviderError(
                "Local SQLite checkpoint append failed"
            ) from error

    def verify_local_history(self):
        """Verify stored signatures and hash links; reports local evidence only."""
        adapter_keys = self._trusted_keys
        envelopes = self.read_history_signed()
        previous = None
        previous_hash = None
        for expected_sequence, envelope in enumerate(envelopes):
            verified = verify_checkpoint_envelope_v2(
                envelope, adapter_keys,
                expected_chain_id=self._chain_id,
                expected_genesis_hash=self._genesis_hash,
            )
            record = verified["record"]
            if record["sequence"] != expected_sequence:
                raise V2CheckpointProviderError(
                    "Local SQLite checkpoint history has a sequence gap"
                )
            if expected_sequence == 0:
                if record["height"] != 0 or record["previous_record_hash"] is not None:
                    raise V2CheckpointProviderError("Invalid local bootstrap record")
            else:
                validate_checkpoint_successor_v2(
                    previous, record, expected_chain_id=self._chain_id,
                    expected_genesis_hash=self._genesis_hash,
                )
                if record["height"] != previous["height"] + 1:
                    raise V2CheckpointProviderError("Local history skipped a block height")
            previous = record
            previous_hash = checkpoint_record_hash_v2(
                record, expected_chain_id=self._chain_id,
                expected_genesis_hash=self._genesis_hash,
            )
        return {
            "valid": True,
            "record_count": len(envelopes),
            "tip_sequence": None if previous is None else previous["sequence"],
            "tip_height": None if previous is None else previous["height"],
            "rollback_resistant": False,
        }
