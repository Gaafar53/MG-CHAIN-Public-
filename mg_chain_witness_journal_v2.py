"""Signed append-only reference journal for one V2 checkpoint witness.

This SQLite backend is a local reference implementation for testing only.
Its database and backups are rollbackable. Anti-rollback detection requires
the caller to retain the returned head anchor outside this database and to
authenticate that anchor independently.
"""
import hashlib
import json
import re
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError


_HEX_32 = re.compile(r"[0-9a-f]{64}")
_HEX_64 = re.compile(r"[0-9a-f]{128}")
_PIN_FIELDS = {"chain_id", "genesis_hash", "sequence", "record_hash"}
_ENTRY_FIELDS = {
    "journal_sequence", "witness_id", "chain_id", "genesis_hash",
    "pin_sequence", "record_hash", "previous_entry_hash",
}
_ANCHOR_FIELDS = {
    "witness_id", "journal_sequence", "entry_hash",
    "pin_sequence", "record_hash",
}
_ENTRY_DOMAIN = b"MG-CHAIN-V2-WITNESS-JOURNAL-ENTRY\x00"
_HASH_DOMAIN = b"MG-CHAIN-V2-WITNESS-JOURNAL-HASH\x00"


class V2WitnessJournalError(V2CheckpointProviderError):
    """Witness journal validation, append, or verification failed."""


def _canonical_json(value):
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V2WitnessJournalError("Witness journal data is not canonical JSON") from error


def _validate_pin(pin, *, expected_chain_id, expected_genesis_hash):
    if not isinstance(pin, dict) or set(pin) != _PIN_FIELDS:
        raise V2WitnessJournalError("Checkpoint pin has an invalid schema")
    if (type(expected_chain_id) is not int
            or type(pin["chain_id"]) is not int
            or pin["chain_id"] != expected_chain_id):
        raise V2WitnessJournalError("Checkpoint pin chain ID mismatch")
    if (not isinstance(expected_genesis_hash, str)
            or not _HEX_32.fullmatch(expected_genesis_hash)
            or pin["genesis_hash"] != expected_genesis_hash):
        raise V2WitnessJournalError("Checkpoint pin genesis hash mismatch")
    if type(pin["sequence"]) is not int or pin["sequence"] < 0:
        raise V2WitnessJournalError("Checkpoint pin sequence is invalid")
    if (not isinstance(pin["record_hash"], str)
            or not _HEX_32.fullmatch(pin["record_hash"])):
        raise V2WitnessJournalError("Checkpoint pin record hash is invalid")
    return dict(pin)


def _entry_hash(entry, signature_hex):
    return hashlib.sha256(
        _HASH_DOMAIN + _canonical_json(entry) + bytes.fromhex(signature_hex)
    ).hexdigest()


class SQLiteWitnessJournalV2:
    """One-witness signed journal; SQLite is explicitly not an anti-rollback store.

    private_key must be an Ed25519PrivateKey held by the caller. The key is
    never written to the journal database. Public-key trust and external-anchor
    custody are the caller's responsibility.
    """

    def __init__(
        self, db_path, *, witness_id, private_key, trusted_public_key=None,
        expected_chain_id, expected_genesis_hash,
    ):
        if not isinstance(db_path, str) or not db_path:
            raise V2WitnessJournalError("A file-backed journal path is required")
        if (not isinstance(witness_id, str) or not witness_id.strip()
                or len(witness_id) > 128):
            raise V2WitnessJournalError("Witness ID is invalid")
        if not isinstance(private_key, Ed25519PrivateKey):
            raise V2WitnessJournalError("An Ed25519 private key object is required")
        if type(expected_chain_id) is not int:
            raise V2WitnessJournalError("Expected chain ID must be an integer")
        if (not isinstance(expected_genesis_hash, str)
                or not _HEX_32.fullmatch(expected_genesis_hash)):
            raise V2WitnessJournalError("Expected genesis hash is invalid")
        derived_public_key = private_key.public_key()
        if trusted_public_key is None:
            trusted_public_key = derived_public_key
        if not isinstance(trusted_public_key, Ed25519PublicKey):
            raise V2WitnessJournalError("Trusted Ed25519 public key is required")
        derived_raw = derived_public_key.public_bytes_raw()
        trusted_raw = trusted_public_key.public_bytes_raw()
        if derived_raw != trusted_raw:
            raise V2WitnessJournalError("Private key does not match trusted witness public key")

        self.db_path = db_path
        self.witness_id = witness_id
        self.private_key = private_key
        self.public_key = trusted_public_key
        self.expected_chain_id = expected_chain_id
        self.expected_genesis_hash = expected_genesis_hash
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self):
        connection = self._connect()
        try:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS witness_journal_v2 (
                    journal_sequence INTEGER PRIMARY KEY,
                    witness_id TEXT NOT NULL,
                    entry_json TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    entry_hash TEXT NOT NULL UNIQUE
                )
            """)
        except sqlite3.Error as error:
            raise V2WitnessJournalError("Could not initialize witness journal") from error
        finally:
            connection.close()

    def _verify_rows(self, rows):
        verified = []
        previous_hash = None
        previous_pin_sequence = None
        for expected_sequence, row in enumerate(rows):
            journal_sequence, witness_id, entry_json, signature_hex, stored_hash = row
            try:
                entry = json.loads(entry_json)
            except (TypeError, ValueError) as error:
                raise V2WitnessJournalError("Witness journal contains invalid JSON") from error
            if (not isinstance(entry, dict) or set(entry) != _ENTRY_FIELDS
                    or type(journal_sequence) is not int
                    or journal_sequence != expected_sequence
                    or type(entry["journal_sequence"]) is not int
                    or entry["journal_sequence"] != expected_sequence
                    or witness_id != self.witness_id
                    or entry["witness_id"] != self.witness_id):
                raise V2WitnessJournalError("Witness journal sequence or identity is invalid")
            if (type(entry["chain_id"]) is not int
                    or entry["chain_id"] != self.expected_chain_id
                    or not isinstance(entry["genesis_hash"], str)
                    or entry["genesis_hash"] != self.expected_genesis_hash):
                raise V2WitnessJournalError("Witness journal chain identity mismatch")
            if (type(entry["pin_sequence"]) is not int
                    or entry["pin_sequence"] != expected_sequence):
                raise V2WitnessJournalError("Witness journal checkpoint sequence is invalid")
            if (not isinstance(entry["record_hash"], str)
                    or not _HEX_32.fullmatch(entry["record_hash"])
                    or entry["previous_entry_hash"] != previous_hash):
                raise V2WitnessJournalError("Witness journal hash linkage is invalid")
            if (not isinstance(signature_hex, str)
                    or not _HEX_64.fullmatch(signature_hex)):
                raise V2WitnessJournalError("Witness journal signature encoding is invalid")
            try:
                self.public_key.verify(
                    bytes.fromhex(signature_hex),
                    _ENTRY_DOMAIN + _canonical_json(entry),
                )
            except (InvalidSignature, ValueError) as error:
                raise V2WitnessJournalError("Witness journal signature verification failed") from error
            calculated_hash = _entry_hash(entry, signature_hex)
            if calculated_hash != stored_hash:
                raise V2WitnessJournalError("Witness journal entry hash mismatch")
            if (previous_pin_sequence is not None
                    and entry["pin_sequence"] != previous_pin_sequence + 1):
                raise V2WitnessJournalError("Witness checkpoint pin history is not contiguous")
            verified.append({
                **entry,
                "signature": signature_hex,
                "entry_hash": calculated_hash,
            })
            previous_hash = calculated_hash
            previous_pin_sequence = entry["pin_sequence"]
        return tuple(verified)

    def append_pin(self, pin, *, expected_journal_sequence, expected_entry_hash):
        """Atomically append exactly one next checkpoint pin and return its receipt."""
        candidate = _validate_pin(
            pin, expected_chain_id=self.expected_chain_id,
            expected_genesis_hash=self.expected_genesis_hash,
        )
        if expected_journal_sequence is None:
            if expected_entry_hash is not None:
                raise V2WitnessJournalError("Empty journal CAS requires a null expected hash")
        elif (type(expected_journal_sequence) is not int
              or expected_journal_sequence < 0
              or not isinstance(expected_entry_hash, str)
              or not _HEX_32.fullmatch(expected_entry_hash)):
            raise V2WitnessJournalError("Expected journal head is malformed")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                "SELECT journal_sequence, witness_id, entry_json, signature_hex, entry_hash "
                "FROM witness_journal_v2 ORDER BY journal_sequence"
            ).fetchall()
            verified_history = self._verify_rows(rows)
            if not verified_history:
                current_sequence = None
                current_hash = None
                previous_pin_sequence = None
            else:
                current_entry = verified_history[-1]
                current_sequence = current_entry["journal_sequence"]
                current_hash = current_entry["entry_hash"]
                previous_pin_sequence = current_entry["pin_sequence"]
            if (current_sequence != expected_journal_sequence
                    or current_hash != expected_entry_hash):
                raise V2WitnessJournalError("Witness journal compare-and-append conflict")
            expected_pin_sequence = 0 if previous_pin_sequence is None else previous_pin_sequence + 1
            if candidate["sequence"] != expected_pin_sequence:
                raise V2WitnessJournalError("Checkpoint pin must advance by exactly one sequence")

            journal_sequence = 0 if current_sequence is None else current_sequence + 1
            entry = {
                "journal_sequence": journal_sequence,
                "witness_id": self.witness_id,
                "chain_id": candidate["chain_id"],
                "genesis_hash": candidate["genesis_hash"],
                "pin_sequence": candidate["sequence"],
                "record_hash": candidate["record_hash"],
                "previous_entry_hash": current_hash,
            }
            message = _ENTRY_DOMAIN + _canonical_json(entry)
            signature_hex = self.private_key.sign(message).hex()
            digest = _entry_hash(entry, signature_hex)
            connection.execute(
                "INSERT INTO witness_journal_v2 "
                "(journal_sequence, witness_id, entry_json, signature_hex, entry_hash) "
                "VALUES (?, ?, ?, ?, ?)",
                (journal_sequence, self.witness_id,
                 _canonical_json(entry).decode("ascii"), signature_hex, digest),
            )
            connection.execute("COMMIT")
            return {
                **entry,
                "signature": signature_hex,
                "entry_hash": digest,
                "anchor_provenance_independently_authenticated": False,
                "rollback_resistant": False,
                "finalized": False,
            }
        except V2WitnessJournalError:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        except (sqlite3.Error, ValueError, KeyError, TypeError) as error:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise V2WitnessJournalError("Witness journal append failed") from error
        finally:
            connection.close()

    def read_journal_authenticated(self):
        """Read and cryptographically verify the complete local journal."""
        connection = self._connect()
        try:
            rows = connection.execute(
                "SELECT journal_sequence, witness_id, entry_json, signature_hex, entry_hash "
                "FROM witness_journal_v2 ORDER BY journal_sequence"
            ).fetchall()
        except sqlite3.Error as error:
            raise V2WitnessJournalError("Could not read witness journal") from error
        finally:
            connection.close()
        return self._verify_rows(rows)

    def current_anchor(self):
        """Return the current verified head; caller must retain it independently."""
        history = self.read_journal_authenticated()
        if not history:
            raise V2WitnessJournalError("Witness journal is not bootstrapped")
        head = history[-1]
        return {
            "witness_id": head["witness_id"],
            "journal_sequence": head["journal_sequence"],
            "entry_hash": head["entry_hash"],
            "pin_sequence": head["pin_sequence"],
            "record_hash": head["record_hash"],
        }

    def verify_against_external_anchor(self, anchor):
        """Require the local journal head to match a caller-retained external anchor."""
        if not isinstance(anchor, dict) or set(anchor) != _ANCHOR_FIELDS:
            raise V2WitnessJournalError("External witness anchor has an invalid schema")
        if (not isinstance(anchor["witness_id"], str)
                or anchor["witness_id"] != self.witness_id
                or type(anchor["journal_sequence"]) is not int
                or anchor["journal_sequence"] < 0
                or type(anchor["pin_sequence"]) is not int
                or anchor["pin_sequence"] < 0
                or not isinstance(anchor["entry_hash"], str)
                or not _HEX_32.fullmatch(anchor["entry_hash"])
                or not isinstance(anchor["record_hash"], str)
                or not _HEX_32.fullmatch(anchor["record_hash"])):
            raise V2WitnessJournalError("External witness anchor values are invalid")
        head = self.current_anchor()
        if head != anchor:
            raise V2WitnessJournalError(
                "Local witness journal head does not match externally retained anchor"
            )
        return {
            "external_anchor_matched": True,
            "journal_sequence": head["journal_sequence"],
            "pin_sequence": head["pin_sequence"],
            "entry_hash": head["entry_hash"],
            "anchor_provenance_independently_authenticated": False,
            "rollback_resistant": False,
            "finalized": False,
        }
