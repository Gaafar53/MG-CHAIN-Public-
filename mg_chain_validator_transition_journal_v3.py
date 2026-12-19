"""Durable evidence-only journal for V3 validator-set transitions."""
import hashlib
import json
import sqlite3
from pathlib import Path

from mg_chain_validator_transition_v3 import (
    V3ValidatorTransitionError, verify_validator_set_transition_v3,
)
from mg_chain_consensus_votes_v3 import V3VoteError, validator_set_hash_v3

JOURNAL_DOMAIN = b"MG-CHAIN-VALIDATOR-TRANSITION-JOURNAL-v1" + bytes((0,))
ZERO_HASH = "0" * 64
MAX_RECORD_BYTES = 1024 * 1024


class V3TransitionJournalError(ValueError):
    """Invalid or inconsistent persisted validator transition history."""


def _canonical_json(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise V3TransitionJournalError("Journal record is not canonical JSON") from error


def _record_hash(previous_hash, transition_json, signatures_json):
    payload = (JOURNAL_DOMAIN + previous_hash.encode("ascii") + bytes((0,))
               + transition_json.encode("ascii") + bytes((0,))
               + signatures_json.encode("ascii"))
    return hashlib.sha256(payload).hexdigest()


class V3ValidatorTransitionJournal:
    """SQLite journal verified from an external trust anchor; never activates sets."""

    def __init__(self, path):
        self.path = str(Path(path))
        if self.path == ":memory:":
            raise V3TransitionJournalError("A durable file path is required")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        db = self._connect()
        try:
            db.execute("""
                CREATE TABLE IF NOT EXISTS v3_validator_transitions (
                    epoch INTEGER PRIMARY KEY,
                    previous_record_hash TEXT NOT NULL,
                    record_hash TEXT UNIQUE NOT NULL,
                    transition_json BLOB NOT NULL,
                    signatures_json BLOB NOT NULL
                )
            """)
        finally:
            db.close()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def decode_next_validator_public_keys(transition):
        import base64
        return {
            identity: base64.b64decode(encoded, validate=True)
            for identity, encoded in transition["next_validators"].items()
        }

    def _verify_rows(self, rows, *, trusted_initial_epoch,
                     trusted_initial_validator_public_keys,
                     expected_initial_validator_set_hash,
                     expected_history_head_hash=None):
        if type(trusted_initial_epoch) is not int or trusted_initial_epoch < 0:
            raise V3TransitionJournalError("Trusted initial epoch is invalid")
        if not isinstance(trusted_initial_validator_public_keys, dict):
            raise V3TransitionJournalError("Trusted initial validator set is required")
        try:
            calculated_initial_hash = validator_set_hash_v3(
                trusted_initial_epoch, trusted_initial_validator_public_keys)
        except (V3VoteError, TypeError) as error:
            raise V3TransitionJournalError("Trusted initial validator set is invalid") from error
        if calculated_initial_hash != expected_initial_validator_set_hash:
            raise V3TransitionJournalError("Initial validator-set anchor hash mismatch")
        epoch = trusted_initial_epoch
        validators = dict(trusted_initial_validator_public_keys)
        set_hash = expected_initial_validator_set_hash
        previous_record_hash = ZERO_HASH
        last_activation_height = 0

        for row_epoch, stored_previous_hash, stored_record_hash, raw_transition, raw_signatures in rows:
            if not isinstance(raw_transition, (bytes, str)) or not isinstance(raw_signatures, (bytes, str)):
                raise V3TransitionJournalError("Stored transition record has an invalid encoding")
            transition_size = len(raw_transition if isinstance(raw_transition, bytes) else raw_transition.encode("utf-8"))
            signatures_size = len(raw_signatures if isinstance(raw_signatures, bytes) else raw_signatures.encode("utf-8"))
            if transition_size + signatures_size > MAX_RECORD_BYTES:
                raise V3TransitionJournalError("Stored transition journal record exceeds size limit")
            try:
                transition = json.loads(raw_transition)
                signatures = json.loads(raw_signatures)
            except (TypeError, ValueError) as error:
                raise V3TransitionJournalError("Stored transition JSON is malformed") from error
            if not isinstance(transition, dict) or not isinstance(signatures, list):
                raise V3TransitionJournalError("Stored transition record has an invalid shape")
            if stored_previous_hash != previous_record_hash or transition.get("next_epoch") != row_epoch:
                raise V3TransitionJournalError("Transition journal chain or epoch sequence is broken")
            transition_json = _canonical_json(transition)
            signatures_json = _canonical_json(signatures)
            calculated_hash = _record_hash(previous_record_hash, transition_json, signatures_json)
            if calculated_hash != stored_record_hash:
                raise V3TransitionJournalError("Transition journal record hash mismatch")
            try:
                evidence = verify_validator_set_transition_v3(
                    transition, signatures, validators,
                    expected_current_epoch=epoch,
                    expected_current_validator_set_hash=set_hash,
                )
            except V3ValidatorTransitionError as error:
                raise V3TransitionJournalError("Persisted transition failed cryptographic verification") from error
            if transition["activation_height"] <= last_activation_height:
                raise V3TransitionJournalError("Transition activation heights must increase")
            validators = self.decode_next_validator_public_keys(transition)
            epoch = evidence["next_epoch"]
            set_hash = evidence["next_validator_set_hash"]
            last_activation_height = transition["activation_height"]
            previous_record_hash = calculated_hash

        if expected_history_head_hash is not None and previous_record_hash != expected_history_head_hash:
            raise V3TransitionJournalError("History head does not match the externally pinned hash")
        return {
            "verified_transitions": len(rows),
            "current_epoch": epoch,
            "current_validator_set_hash": set_hash,
            "history_head_hash": previous_record_hash,
            "last_activation_height": last_activation_height,
            "status": "VERIFIED_TRANSITION_HISTORY_EVIDENCE_ONLY",
            "activated": False,
            "active_validator_set_changed": False,
        }

    def read_verified_history(self, *, trusted_initial_epoch,
                              trusted_initial_validator_public_keys,
                              expected_initial_validator_set_hash,
                              expected_history_head_hash=None):
        """Return verified transition proposals and state from one read snapshot."""
        db = self._connect()
        try:
            db.execute("BEGIN")
            rows = db.execute(
                "SELECT epoch, previous_record_hash, record_hash, transition_json, signatures_json "
                "FROM v3_validator_transitions ORDER BY epoch"
            ).fetchall()
            state = self._verify_rows(
                rows, trusted_initial_epoch=trusted_initial_epoch,
                trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
                expected_initial_validator_set_hash=expected_initial_validator_set_hash,
                expected_history_head_hash=expected_history_head_hash,
            )
            transitions = [json.loads(row[3]) for row in rows]
            db.rollback()
            return {"state": state, "transitions": transitions}
        except Exception:
            if db.in_transaction:
                db.rollback()
            raise
        finally:
            db.close()

    def verify_history(self, *, trusted_initial_epoch,
                       trusted_initial_validator_public_keys,
                       expected_initial_validator_set_hash,
                       expected_history_head_hash=None):
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT epoch, previous_record_hash, record_hash, transition_json, signatures_json "
                "FROM v3_validator_transitions ORDER BY epoch"
            ).fetchall()
        finally:
            db.close()
        return self._verify_rows(
            rows, trusted_initial_epoch=trusted_initial_epoch,
            trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
            expected_initial_validator_set_hash=expected_initial_validator_set_hash,
            expected_history_head_hash=expected_history_head_hash,
        )

    def append_transition(self, transition, signatures, *,
                          trusted_initial_epoch,
                          trusted_initial_validator_public_keys,
                          expected_initial_validator_set_hash,
                          expected_history_head_hash=None):
        transition_json = _canonical_json(transition)
        signatures_json = _canonical_json(signatures)
        if len(transition_json.encode("ascii")) + len(signatures_json.encode("ascii")) > MAX_RECORD_BYTES:
            raise V3TransitionJournalError("Transition journal record exceeds size limit")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                "SELECT epoch, previous_record_hash, record_hash, transition_json, signatures_json "
                "FROM v3_validator_transitions ORDER BY epoch"
            ).fetchall()
            state = self._verify_rows(
                rows, trusted_initial_epoch=trusted_initial_epoch,
                trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
                expected_initial_validator_set_hash=expected_initial_validator_set_hash,
                expected_history_head_hash=expected_history_head_hash,
            )
            validators = dict(trusted_initial_validator_public_keys)
            for row in rows:
                validators = self.decode_next_validator_public_keys(json.loads(row[3]))
            try:
                evidence = verify_validator_set_transition_v3(
                    transition, signatures, validators,
                    expected_current_epoch=state["current_epoch"],
                    expected_current_validator_set_hash=state["current_validator_set_hash"],
                )
            except V3ValidatorTransitionError as error:
                raise V3TransitionJournalError("New transition evidence is invalid") from error
            if transition["activation_height"] <= state["last_activation_height"]:
                raise V3TransitionJournalError("Transition activation heights must increase")
            previous_hash = state["history_head_hash"]
            record_hash = _record_hash(previous_hash, transition_json, signatures_json)
            db.execute(
                "INSERT INTO v3_validator_transitions "
                "(epoch, previous_record_hash, record_hash, transition_json, signatures_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (evidence["next_epoch"], previous_hash, record_hash,
                 transition_json.encode("ascii"), signatures_json.encode("ascii")),
            )
            db.execute("COMMIT")
            return {
                "verified": True, "epoch": evidence["next_epoch"],
                "record_hash": record_hash, "history_head_hash": record_hash,
                "status": "APPENDED_VERIFIED_EVIDENCE_ONLY",
                "activated": False, "active_validator_set_changed": False,
            }
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()
