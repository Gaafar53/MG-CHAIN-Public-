"""Signed MG-CHAIN round-change evidence (experimental; no unlock authority).

A round-change certificate proves only that a validator quorum reported a
destination round. It never clears or changes a block lock.
"""
import base64
import hashlib
from contextlib import closing
import json
import sqlite3
from pathlib import Path

from mg_chain_crypto import BadSignatureError, NIST256p, SigningKey, VerifyingKey, util
from mg_chain_crypto import UnexpectedDER
from mg_chain_crypto import MalformedPointError

from mg_chain_consensus import CHAIN_ID, NETWORK, PROTOCOL_VERSION, ValidatorSet

DOMAIN = b"MG-CHAIN-ROUND-CHANGE-v1\x00"
HASH_LENGTH = 64


class RoundChangeError(ValueError):
    """Invalid round-change message or certificate."""


def _identity(key):
    if not isinstance(key, SigningKey) or key.curve != NIST256p:
        raise RoundChangeError("Round-change signer must use P-256")
    return "mgp1-" + hashlib.sha256(key.get_verifying_key().to_der()).hexdigest()


def _validate_lock_report(lock, new_round):
    if lock is None:
        return
    if not isinstance(lock, dict) or set(lock) != {
        "round", "block_hash", "parent_hash"
    }:
        raise RoundChangeError("Malformed lock report")
    if type(lock["round"]) is not int or lock["round"] < 0:
        raise RoundChangeError("Lock round must be a non-negative integer")
    if lock["round"] >= new_round:
        raise RoundChangeError("Reported lock round must be below destination round")
    for field in ("block_hash", "parent_hash"):
        value = lock[field]
        if (not isinstance(value, str) or len(value) != HASH_LENGTH
                or any(ch not in "0123456789abcdef" for ch in value)):
            raise RoundChangeError("Lock hashes must be lowercase 32-byte hex")


def _unsigned(height, new_round, validator_id, lock):
    return {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "height": height,
        "new_round": new_round,
        "validator_id": validator_id,
        "lock": lock,
    }


def _payload(message):
    return DOMAIN + json.dumps(
        _unsigned(message["height"], message["new_round"],
                  message["validator_id"], message["lock"]),
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")


def sign_round_change(signing_key, *, height, new_round, lock=None):
    """Create a signed report for a destination round; does not unlock."""
    if type(height) is not int or height < 1:
        raise RoundChangeError("Height must be a positive integer")
    if type(new_round) is not int or new_round < 1:
        raise RoundChangeError("Destination round must be a positive integer")
    _validate_lock_report(lock, new_round)
    identity = _identity(signing_key)
    message = _unsigned(height, new_round, identity, lock)
    signature = signing_key.sign(
        _payload(message), hashfunc=hashlib.sha256,
        sigencode=util.sigencode_der,
    )
    message["signature"] = base64.b64encode(signature).decode("ascii")
    return message


def verify_round_change(message, public_key_der):
    """Verify one signed round-change report and its exact schema."""
    required = {
        "network", "chain_id", "protocol_version", "height",
        "new_round", "validator_id", "lock", "signature",
    }
    if not isinstance(message, dict) or set(message) != required:
        raise RoundChangeError("Malformed round-change message")
    if (message["network"] != NETWORK
            or type(message["chain_id"]) is not int or message["chain_id"] != CHAIN_ID
            or type(message["protocol_version"]) is not int
            or message["protocol_version"] != PROTOCOL_VERSION):
        raise RoundChangeError("Round-change network or protocol mismatch")
    if type(message["height"]) is not int or message["height"] < 1:
        raise RoundChangeError("Height must be a positive integer")
    if type(message["new_round"]) is not int or message["new_round"] < 1:
        raise RoundChangeError("Destination round must be a positive integer")
    _validate_lock_report(message["lock"], message["new_round"])
    try:
        key = VerifyingKey.from_der(public_key_der)
        if key.curve != NIST256p or key.to_der() != public_key_der:
            raise RoundChangeError("Public key must be canonical P-256 DER")
        identity = "mgp1-" + hashlib.sha256(public_key_der).hexdigest()
        if message["validator_id"] != identity:
            raise RoundChangeError("Validator identity/public key mismatch")
        signature = base64.b64decode(message["signature"], validate=True)
        key.verify(signature, _payload(message), hashfunc=hashlib.sha256,
                   sigdecode=util.sigdecode_der)
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError,
            BadSignatureError) as error:
        if isinstance(error, RoundChangeError):
            raise
        raise RoundChangeError("Invalid round-change signature or encoding") from error
    return {"valid": True, "validator_id": identity,
            "height": message["height"], "new_round": message["new_round"]}


def verify_round_change_certificate(messages, validator_set, *, height,
                                    new_round):
    """Verify distinct-validator quorum for a destination round.

    The result is evidence only. It does not establish a safe proposal,
    unlock a validator, authorize a PREVOTE, commit a block, or finalize.
    """
    if not isinstance(validator_set, ValidatorSet):
        raise RoundChangeError("A validated fixed validator set is required")
    if type(height) is not int or height < 1:
        raise RoundChangeError("Height must be a positive integer")
    if type(new_round) is not int or new_round < 1:
        raise RoundChangeError("Destination round must be a positive integer")
    if not isinstance(messages, list):
        raise RoundChangeError("Round-change certificate must be a list")
    seen = set()
    reports = []
    for message in messages:
        if not isinstance(message, dict):
            raise RoundChangeError("Malformed round-change certificate entry")
        identity = message.get("validator_id")
        try:
            public_key = validator_set.public_key(identity)
            verify_round_change(message, public_key)
        except Exception as error:
            raise RoundChangeError("Invalid or unknown round-change signer") from error
        if message["height"] != height or message["new_round"] != new_round:
            raise RoundChangeError("Round-change certificate target mismatch")
        if identity in seen:
            raise RoundChangeError("Duplicate round-change signer")
        seen.add(identity)
        reports.append({"validator_id": identity, "lock": message["lock"]})
    if len(seen) < validator_set.quorum:
        raise RoundChangeError("Round-change quorum not reached")
    return {
        "valid": True,
        "height": height,
        "new_round": new_round,
        "signer_count": len(seen),
        "quorum_required": validator_set.quorum,
        "lock_reports": reports,
        "unlocked": False,
        "status": "VERIFIED_ROUND_CHANGE_CERTIFICATE_ONLY",
    }


class RoundChangeJournal:
    """Durably sign once per (validator, height, destination-round) slot."""

    def __init__(self, path):
        if path == ":memory:":
            raise RoundChangeError("A durable database path is required")
        self.path = str(Path(path))
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS round_change_messages (
                    validator_id TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    new_round INTEGER NOT NULL,
                    lock_json BLOB NOT NULL,
                    message_json BLOB NOT NULL,
                    PRIMARY KEY (validator_id, height, new_round)
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def sign_once(self, signing_key, *, height, new_round, lock=None):
        """Persist one exact lock report before returning its signed message."""
        identity = _identity(signing_key)
        # Validate all fields before opening the transaction.
        candidate = sign_round_change(
            signing_key, height=height, new_round=new_round, lock=lock)
        lock_json = json.dumps(lock, sort_keys=True, separators=(",", ":"))
        message_json = json.dumps(
            candidate, sort_keys=True, separators=(",", ":"))
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT lock_json, message_json FROM round_change_messages
                   WHERE validator_id=? AND height=? AND new_round=?""",
                (identity, height, new_round),
            ).fetchone()
            if row is not None:
                if row[0] != lock_json:
                    raise RoundChangeError(
                        "Conflicting round-change report refused for this slot")
                db.execute("COMMIT")
                return json.loads(row[1])
            highest = db.execute(
                """SELECT MAX(new_round) FROM round_change_messages
                   WHERE validator_id=? AND height=?""",
                (identity, height),
            ).fetchone()[0]
            if highest is not None and new_round < highest:
                raise RoundChangeError(
                    "Stale round-change destination refused for this height")
            db.execute(
                """INSERT INTO round_change_messages
                   (validator_id,height,new_round,lock_json,message_json)
                   VALUES (?,?,?,?,?)""",
                (identity, height, new_round, lock_json, message_json),
            )
            db.execute("COMMIT")
            return candidate
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()
