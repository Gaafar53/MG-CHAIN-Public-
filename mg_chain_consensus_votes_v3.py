"""Isolated protocol-v3 signed votes bound to a canonical validator-set epoch/hash.

This module is evidence-only. It does not implement unlock, round-change,
block commit, or finality. Protocol v2 remains unchanged and separate.
"""
import base64
import hashlib
import json
import re

from mg_chain_crypto import (
    BadSignatureError, MalformedPointError, NIST256p, SigningKey,
    UnexpectedDER, VerifyingKey, util,
)

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 3
MAX_SIGNATURE_B64_CHARS = 128
DOMAIN = b"MG-CHAIN-PHASE-VOTE-v3\x00"
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
PEER_ID_RE = re.compile(r"^mgp1-[0-9a-f]{64}$")
PHASES = {"PREVOTE", "PRECOMMIT"}
VOTE_FIELDS = {
    "network", "chain_id", "protocol_version", "validator_set_epoch",
    "validator_set_hash", "height", "round", "phase", "block_hash",
    "parent_hash", "validator_id", "signature",
}


class V3VoteError(ValueError):
    """Invalid v3 vote or validator-set configuration."""


def validator_id_v3(public_key_der):
    if not isinstance(public_key_der, bytes) or not public_key_der or len(public_key_der) > 1024:
        raise V3VoteError("Bounded DER public key required")
    try:
        key = VerifyingKey.from_der(public_key_der)
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError) as error:
        raise V3VoteError("Invalid public key DER") from error
    if key.curve != NIST256p or key.to_der() != public_key_der:
        raise V3VoteError("Canonical P-256 public key required")
    return "mgp1-" + hashlib.sha256(public_key_der).hexdigest()


def _validate_validator_set(epoch, validator_public_keys):
    if type(epoch) is not int or epoch < 0:
        raise V3VoteError("Validator-set epoch must be a non-negative integer")
    if not isinstance(validator_public_keys, dict) or len(validator_public_keys) < 4:
        raise V3VoteError("A validator set of at least four is required")
    normalized = {}
    key_fingerprints = set()
    for identity, der in validator_public_keys.items():
        actual = validator_id_v3(der)
        if not isinstance(identity, str) or identity != actual:
            raise V3VoteError("Validator identity/public key mismatch")
        if actual in normalized or der in key_fingerprints:
            raise V3VoteError("Duplicate validator identity or public key")
        normalized[actual] = der
        key_fingerprints.add(der)
    if (len(normalized) - 1) % 3 != 0:
        raise V3VoteError("Validator set must satisfy N = 3f + 1")
    return normalized


def validator_set_hash_v3(epoch, validator_public_keys):
    """Hash a canonical, sorted validator-key set and its explicit epoch."""
    normalized = _validate_validator_set(epoch, validator_public_keys)
    body = {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "validator_set_epoch": epoch,
        "validators": [
            {"validator_id": identity,
             "public_key_der": base64.b64encode(normalized[identity]).decode("ascii")}
            for identity in sorted(normalized)
        ],
    }
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True).encode("ascii")
    return hashlib.sha256(b"MG-CHAIN-VALIDATOR-SET-v3\x00" + encoded).hexdigest()


def _validate_target(*, height, round_number, phase, block_hash, parent_hash):
    if type(height) is not int or height < 1:
        raise V3VoteError("Height must be a positive integer")
    if type(round_number) is not int or round_number < 0:
        raise V3VoteError("Round must be a non-negative integer")
    if not isinstance(phase, str) or phase not in PHASES:
        raise V3VoteError("Unsupported vote phase")
    if not isinstance(block_hash, str) or not HASH_RE.fullmatch(block_hash):
        raise V3VoteError("Invalid block hash")
    if not isinstance(parent_hash, str) or not HASH_RE.fullmatch(parent_hash):
        raise V3VoteError("Invalid parent hash")


def _payload(vote):
    body = {key: vote[key] for key in (
        "network", "chain_id", "protocol_version", "validator_set_epoch",
        "validator_set_hash", "height", "round", "phase", "block_hash",
        "parent_hash", "validator_id",
    )}
    return DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True).encode("ascii")


def create_vote_v3(signing_key, validator_public_keys, *, validator_set_epoch,
                   height, round_number, phase, block_hash, parent_hash):
    normalized = _validate_validator_set(validator_set_epoch, validator_public_keys)
    _validate_target(height=height, round_number=round_number, phase=phase,
                     block_hash=block_hash, parent_hash=parent_hash)
    if not isinstance(signing_key, SigningKey) or signing_key.curve != NIST256p:
        raise V3VoteError("P-256 signing key required")
    public_der = signing_key.get_verifying_key().to_der()
    identity = validator_id_v3(public_der)
    if normalized.get(identity) != public_der:
        raise V3VoteError("Local signer is not in the active validator set")
    vote = {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "validator_set_epoch": validator_set_epoch,
        "validator_set_hash": validator_set_hash_v3(
            validator_set_epoch, normalized),
        "height": height,
        "round": round_number,
        "phase": phase,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "validator_id": identity,
    }
    vote["signature"] = base64.b64encode(signing_key.sign(
        _payload(vote), hashfunc=hashlib.sha256,
        sigencode=util.sigencode_der,
    )).decode("ascii")
    return vote


def verify_vote_v3(vote, validator_public_keys, *, expected_validator_set_epoch):
    normalized = _validate_validator_set(expected_validator_set_epoch,
                                        validator_public_keys)
    if not isinstance(vote, dict) or set(vote) != VOTE_FIELDS:
        raise V3VoteError("Malformed v3 vote")
    _validate_target(height=vote["height"], round_number=vote["round"],
                     phase=vote["phase"], block_hash=vote["block_hash"],
                     parent_hash=vote["parent_hash"])
    if (vote["network"] != NETWORK or type(vote["chain_id"]) is not int
            or vote["chain_id"] != CHAIN_ID
            or type(vote["protocol_version"]) is not int
            or vote["protocol_version"] != PROTOCOL_VERSION):
        raise V3VoteError("Vote network, chain, or protocol version mismatch")
    if (type(vote["validator_set_epoch"]) is not int
            or vote["validator_set_epoch"] != expected_validator_set_epoch):
        raise V3VoteError("Stale or unexpected validator-set epoch")
    expected_hash = validator_set_hash_v3(expected_validator_set_epoch, normalized)
    if not isinstance(vote["validator_set_hash"], str) or not HASH_RE.fullmatch(vote["validator_set_hash"]):
        raise V3VoteError("Invalid validator-set hash")
    if vote["validator_set_hash"] != expected_hash:
        raise V3VoteError("Validator-set hash mismatch")
    identity = vote["validator_id"]
    if not isinstance(identity, str):
        raise V3VoteError("Validator identity must be a string")
    public_der = normalized.get(identity)
    if public_der is None:
        raise V3VoteError("Unknown validator for active validator set")
    if not PEER_ID_RE.fullmatch(identity) or identity != validator_id_v3(public_der):
        raise V3VoteError("Validator identity/public key mismatch")
    if (not isinstance(vote["signature"], str)
            or len(vote["signature"]) > MAX_SIGNATURE_B64_CHARS):
        raise V3VoteError("Vote signature must be a bounded base64 string")
    try:
        signature = base64.b64decode(vote["signature"], validate=True)
        VerifyingKey.from_der(public_der).verify(
            signature, _payload(vote), hashfunc=hashlib.sha256,
            sigdecode=util.sigdecode_der,
        )
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError,
            BadSignatureError) as error:
        raise V3VoteError("Invalid v3 vote signature") from error
    return True
