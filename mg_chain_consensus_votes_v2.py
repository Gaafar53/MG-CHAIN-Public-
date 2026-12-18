"""Isolated protocol-v2 vote verification and durable PREVOTE journal.

This is a signing/persistence foundation only. PRECOMMIT signing, round changes,
locks, commits, and finality are deliberately unavailable until a reviewed
v2 locking state machine exists. It never imports or reuses v1 vote signatures.
"""
import base64
import hashlib
import json
import re
import sqlite3
from pathlib import Path

from ecdsa import BadSignatureError, NIST256p, SigningKey, VerifyingKey, util
from ecdsa.der import UnexpectedDER
from ecdsa.errors import MalformedPointError

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 2
DOMAIN = b"MG-CHAIN-PHASE-VOTE-v2\\x00"
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
PEER_ID_RE = re.compile(r"^mgp1-[0-9a-f]{64}$")
PHASES = {"PREVOTE", "PRECOMMIT"}
VOTE_FIELDS = {
    "network", "chain_id", "protocol_version", "height", "round",
    "phase", "block_hash", "parent_hash", "validator_id", "signature",
}


class V2VoteError(ValueError):
    """Invalid v2 vote or unsafe signing request."""


def validator_id_v2(public_key_der):
    if not isinstance(public_key_der, bytes) or not public_key_der or len(public_key_der) > 1024:
        raise V2VoteError("Bounded DER public key required")
    try:
        key = VerifyingKey.from_der(public_key_der)
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError) as error:
        raise V2VoteError("Invalid public key DER") from error
    if key.curve != NIST256p or key.to_der() != public_key_der:
        raise V2VoteError("Canonical P-256 public key required")
    return "mgp1-" + hashlib.sha256(public_key_der).hexdigest()


def _validate_fields(*, height, round_number, phase, block_hash, parent_hash):
    if type(height) is not int or height < 1:
        raise V2VoteError("Height must be a positive integer")
    if type(round_number) is not int or round_number < 0:
        raise V2VoteError("Round must be a non-negative integer")
    if phase not in PHASES:
        raise V2VoteError("Unsupported vote phase")
    if not isinstance(block_hash, str) or not HASH_RE.fullmatch(block_hash):
        raise V2VoteError("Invalid block hash")
    if not isinstance(parent_hash, str) or not HASH_RE.fullmatch(parent_hash):
        raise V2VoteError("Invalid parent hash")


def _payload(vote):
    body = {key: vote[key] for key in (
        "network", "chain_id", "protocol_version", "height", "round",
        "phase", "block_hash", "parent_hash", "validator_id",
    )}
    return DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")


def verify_v2_vote(vote, public_key_der):
    if not isinstance(vote, dict) or set(vote) != VOTE_FIELDS:
        raise V2VoteError("Malformed v2 vote")
    _validate_fields(
        height=vote["height"], round_number=vote["round"],
        phase=vote["phase"], block_hash=vote["block_hash"],
        parent_hash=vote["parent_hash"],
    )
    if (vote["network"] != NETWORK or type(vote["chain_id"]) is not int
            or vote["chain_id"] != CHAIN_ID
            or type(vote["protocol_version"]) is not int
            or vote["protocol_version"] != PROTOCOL_VERSION):
        raise V2VoteError("Vote network, chain, or protocol version mismatch")
    identity = validator_id_v2(public_key_der)
    if vote["validator_id"] != identity:
        raise V2VoteError("Validator identity/public key mismatch")
    try:
        signature = base64.b64decode(vote["signature"], validate=True)
        VerifyingKey.from_der(public_key_der).verify(
            signature, _payload(vote), hashfunc=hashlib.sha256,
            sigdecode=util.sigdecode_der,
        )
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError, BadSignatureError) as error:
        raise V2VoteError("Invalid v2 vote signature") from error
    return True


class V2PrevoteJournal:
    """Crash-persistent sign-once journal; PRECOMMIT signing is intentionally disabled."""

    def __init__(self, path, validator_public_keys):
        if str(path) == ":memory:":
            raise V2VoteError("A durable database path is required")
        if not isinstance(validator_public_keys, dict) or len(validator_public_keys) < 4:
            raise V2VoteError("A fixed validator set of at least four is required")
        normalized = {}
        for identity, der in validator_public_keys.items():
            if validator_id_v2(der) != identity:
                raise V2VoteError("Validator identity/public key mismatch")
            normalized[identity] = der
        if (len(normalized) - 1) % 3 != 0:
            raise V2VoteError("Validator set must satisfy N = 3f + 1")
        self.validator_public_keys = normalized
        self.path = str(Path(path))
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS v2_prevotes (
                    validator_id TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    round INTEGER NOT NULL,
                    block_hash TEXT NOT NULL,
                    parent_hash TEXT NOT NULL,
                    vote_json BLOB NOT NULL,
                    PRIMARY KEY (validator_id, height, round)
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def sign_prevote_once(self, signing_key, *, height, round_number,
                          block_hash, parent_hash):
        _validate_fields(
            height=height, round_number=round_number, phase="PREVOTE",
            block_hash=block_hash, parent_hash=parent_hash,
        )
        if not isinstance(signing_key, SigningKey) or signing_key.curve != NIST256p:
            raise V2VoteError("P-256 signing key required")
        public_der = signing_key.get_verifying_key().to_der()
        identity = validator_id_v2(public_der)
        if identity not in self.validator_public_keys or self.validator_public_keys[identity] != public_der:
            raise V2VoteError("Local signer is not in the configured v2 validator set")
        unsigned = {
            "network": NETWORK, "chain_id": CHAIN_ID,
            "protocol_version": PROTOCOL_VERSION, "height": height,
            "round": round_number, "phase": "PREVOTE",
            "block_hash": block_hash, "parent_hash": parent_hash,
            "validator_id": identity,
        }
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT block_hash,parent_hash,vote_json FROM v2_prevotes
                   WHERE validator_id=? AND height=? AND round=?""",
                (identity, height, round_number),
            ).fetchone()
            if row:
                if row[0] != block_hash or row[1] != parent_hash:
                    raise V2VoteError("Conflicting v2 PREVOTE refused for this height/round")
                db.execute("COMMIT")
                return json.loads(row[2])
            vote = dict(unsigned)
            vote["signature"] = base64.b64encode(signing_key.sign_deterministic(
                _payload(vote), hashfunc=hashlib.sha256,
                sigencode=util.sigencode_der,
            )).decode("ascii")
            encoded = json.dumps(vote, sort_keys=True, separators=(",", ":")).encode("ascii")
            db.execute(
                """INSERT INTO v2_prevotes
                   (validator_id,height,round,block_hash,parent_hash,vote_json)
                   VALUES (?,?,?,?,?,?)""",
                (identity, height, round_number, block_hash, parent_hash, encoded),
            )
            db.execute("COMMIT")
            return vote
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def sign_precommit(self, *args, **kwargs):
        raise V2VoteError(
            "V2 PRECOMMIT signing is disabled until reviewed v2 lock/unlock rules exist"
        )
