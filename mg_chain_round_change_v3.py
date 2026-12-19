"""Signed V3 round-change evidence with explicit, verifiable lock proofs.

Evidence-only: this module does not unlock validators, select proposals for
execution, commit blocks, or establish finality.
"""
import base64
import hashlib
import json
import re

from mg_chain_crypto import (
    BadSignatureError, MalformedPointError, NIST256p, SigningKey,
    UnexpectedDER, VerifyingKey, util,
)
from mg_chain_consensus_votes_v3 import (
    CHAIN_ID, NETWORK, PROTOCOL_VERSION, V3VoteError,
    validator_id_v3, validator_set_hash_v3,
)
from mg_chain_finality_v3 import (
    V3CertificateError, verify_v3_phase_certificate,
)

DOMAIN = b"MG-CHAIN-ROUND-CHANGE-v3\\x00"
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_SIGNATURE_B64_CHARS = 128
MAX_LOCK_VOTES = 100
FIELDS = {
    "network", "chain_id", "protocol_version", "validator_set_epoch",
    "validator_set_hash", "height", "new_round", "validator_id",
    "locked_round", "locked_block_hash", "locked_parent_hash",
    "lock_votes", "signature",
}


class V3RoundChangeError(ValueError):
    """Malformed, invalid, or unsafe V3 round-change evidence."""


def _canonical_lock_votes(votes):
    if not isinstance(votes, list) or len(votes) > MAX_LOCK_VOTES:
        raise V3RoundChangeError("Lock proof must be a bounded vote list")
    if any(not isinstance(vote, dict) for vote in votes):
        raise V3RoundChangeError("Lock proof contains a malformed vote")
    return sorted(votes, key=lambda vote: str(vote.get("validator_id", "")))


def _body(message):
    return {key: message[key] for key in (
        "network", "chain_id", "protocol_version", "validator_set_epoch",
        "validator_set_hash", "height", "new_round", "validator_id",
        "locked_round", "locked_block_hash", "locked_parent_hash",
        "lock_votes",
    )}


def _payload(message):
    return DOMAIN + json.dumps(
        _body(message), sort_keys=True, separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def create_round_change_v3(
    signing_key, validator_public_keys, *, validator_set_epoch,
    height, new_round, locked_round=-1, locked_block_hash=None,
    locked_parent_hash=None, lock_votes=None,
):
    if type(validator_set_epoch) is not int or validator_set_epoch < 0:
        raise V3RoundChangeError("Invalid validator-set epoch")
    if type(height) is not int or height < 1:
        raise V3RoundChangeError("Height must be positive")
    if type(new_round) is not int or new_round < 1:
        raise V3RoundChangeError("New round must be positive")
    if type(locked_round) is not int or locked_round < -1 or locked_round >= new_round:
        raise V3RoundChangeError("Locked round must be -1 or lower than new round")
    try:
        set_hash = validator_set_hash_v3(validator_set_epoch, validator_public_keys)
    except V3VoteError as error:
        raise V3RoundChangeError(str(error)) from error
    if not isinstance(signing_key, SigningKey) or signing_key.curve != NIST256p:
        raise V3RoundChangeError("P-256 signing key required")
    public_der = signing_key.get_verifying_key().to_der()
    identity = validator_id_v3(public_der)
    if validator_public_keys.get(identity) != public_der:
        raise V3RoundChangeError("Signer is not in the active validator set")

    proof = _canonical_lock_votes([] if lock_votes is None else lock_votes)
    if locked_round == -1:
        if locked_block_hash is not None or locked_parent_hash is not None or proof:
            raise V3RoundChangeError("Unlocked round-change must not contain lock evidence")
    else:
        if (not isinstance(locked_block_hash, str) or not HASH_RE.fullmatch(locked_block_hash)
                or not isinstance(locked_parent_hash, str)
                or not HASH_RE.fullmatch(locked_parent_hash) or not proof):
            raise V3RoundChangeError("Locked round-change requires hashes and PREVOTE proof")

    message = {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "validator_set_epoch": validator_set_epoch,
        "validator_set_hash": set_hash,
        "height": height,
        "new_round": new_round,
        "validator_id": identity,
        "locked_round": locked_round,
        "locked_block_hash": locked_block_hash,
        "locked_parent_hash": locked_parent_hash,
        "lock_votes": proof,
    }
    message["signature"] = base64.b64encode(signing_key.sign(
        _payload(message), hashfunc=hashlib.sha256,
        sigencode=util.sigencode_der,
    )).decode("ascii")
    return message


def verify_round_change_v3(
    message, validator_public_keys, *, expected_validator_set_epoch,
    expected_height, expected_new_round,
):
    if not isinstance(message, dict) or set(message) != FIELDS:
        raise V3RoundChangeError("Malformed V3 round-change message")
    if (message["network"] != NETWORK or type(message["chain_id"]) is not int
            or message["chain_id"] != CHAIN_ID
            or type(message["protocol_version"]) is not int
            or message["protocol_version"] != PROTOCOL_VERSION):
        raise V3RoundChangeError("Round-change network or protocol mismatch")
    if (type(message["validator_set_epoch"]) is not int
            or message["validator_set_epoch"] != expected_validator_set_epoch):
        raise V3RoundChangeError("Round-change validator-set epoch mismatch")
    if (type(message["height"]) is not int or message["height"] != expected_height
            or type(message["new_round"]) is not int
            or message["new_round"] != expected_new_round or expected_new_round < 1):
        raise V3RoundChangeError("Round-change height or target round mismatch")
    try:
        set_hash = validator_set_hash_v3(expected_validator_set_epoch, validator_public_keys)
    except V3VoteError as error:
        raise V3RoundChangeError(str(error)) from error
    if message["validator_set_hash"] != set_hash:
        raise V3RoundChangeError("Round-change validator-set hash mismatch")
    identity = message["validator_id"]
    if not isinstance(identity, str) or identity not in validator_public_keys:
        raise V3RoundChangeError("Unknown round-change validator")
    public_der = validator_public_keys[identity]
    if identity != validator_id_v3(public_der):
        raise V3RoundChangeError("Round-change validator identity mismatch")
    signature_text = message["signature"]
    if not isinstance(signature_text, str) or len(signature_text) > MAX_SIGNATURE_B64_CHARS:
        raise V3RoundChangeError("Round-change signature is not bounded base64")
    try:
        signature = base64.b64decode(signature_text, validate=True)
        VerifyingKey.from_der(public_der).verify(
            signature, _payload(message), hashfunc=hashlib.sha256,
            sigdecode=util.sigdecode_der,
        )
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError, BadSignatureError) as error:
        raise V3RoundChangeError("Invalid round-change signature") from error

    locked_round = message["locked_round"]
    if type(locked_round) is not int or locked_round < -1 or locked_round >= expected_new_round:
        raise V3RoundChangeError("Invalid locked round")
    proof = _canonical_lock_votes(message["lock_votes"])
    if locked_round == -1:
        if message["locked_block_hash"] is not None or message["locked_parent_hash"] is not None or proof:
            raise V3RoundChangeError("Unlocked message contains lock evidence")
        return {"valid": True, "validator_id": identity, "locked_round": -1,
                "locked_block_hash": None, "locked_parent_hash": None}
    block_hash = message["locked_block_hash"]
    parent_hash = message["locked_parent_hash"]
    if (not isinstance(block_hash, str) or not HASH_RE.fullmatch(block_hash)
            or not isinstance(parent_hash, str) or not HASH_RE.fullmatch(parent_hash)):
        raise V3RoundChangeError("Invalid locked block or parent hash")
    try:
        verify_v3_phase_certificate(
            proof, validator_public_keys,
            expected_validator_set_epoch=expected_validator_set_epoch,
            phase="PREVOTE", height=expected_height, round_number=locked_round,
            block_hash=block_hash, parent_hash=parent_hash,
        )
    except V3CertificateError as error:
        raise V3RoundChangeError("Invalid lock PREVOTE certificate") from error
    return {"valid": True, "validator_id": identity,
            "locked_round": locked_round, "locked_block_hash": block_hash,
            "locked_parent_hash": parent_hash}


def verify_round_change_certificate_v3(
    messages, validator_public_keys, *, expected_validator_set_epoch,
    expected_height, expected_new_round,
):
    if not isinstance(messages, list) or len(messages) > len(validator_public_keys):
        raise V3RoundChangeError("Invalid round-change certificate size")
    quorum = 2 * ((len(validator_public_keys) - 1) // 3) + 1
    if len(validator_public_keys) < 4 or (len(validator_public_keys) - 1) % 3 != 0:
        raise V3RoundChangeError("Validator set must satisfy N = 3f + 1")
    seen = set()
    verified = []
    for message in messages:
        result = verify_round_change_v3(
            message, validator_public_keys,
            expected_validator_set_epoch=expected_validator_set_epoch,
            expected_height=expected_height, expected_new_round=expected_new_round,
        )
        if result["validator_id"] in seen:
            raise V3RoundChangeError("Duplicate round-change signer")
        seen.add(result["validator_id"])
        verified.append(result)
    if len(seen) < quorum:
        raise V3RoundChangeError("Insufficient round-change quorum")

    locked = [item for item in verified if item["locked_round"] >= 0]
    if not locked:
        selected = None
    else:
        highest = max(item["locked_round"] for item in locked)
        candidates = {(
            item["locked_block_hash"], item["locked_parent_hash"]
        ) for item in locked if item["locked_round"] == highest}
        if len(candidates) != 1:
            raise V3RoundChangeError("Conflicting locks at the highest locked round")
        block_hash, parent_hash = next(iter(candidates))
        selected = {"locked_round": highest, "block_hash": block_hash,
                    "parent_hash": parent_hash}
    return {
        "valid": True, "height": expected_height, "new_round": expected_new_round,
        "valid_signers": len(seen), "quorum_required": quorum,
        "selected_lock": selected,
        "status": "VERIFIED_V3_ROUND_CHANGE_EVIDENCE_ONLY",
        "unlock_authorized": False, "proposal_authorized": False,
        "committed": False, "finalized": False,
    }
