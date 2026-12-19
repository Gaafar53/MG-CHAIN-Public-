"""Protocol-v2 round-change evidence; never unlocks or commits.

Each signed report binds its lock summary to MG-CHAIN/network/chain/protocol,
height and destination round. Non-null lock summaries require a matching
portable v2 PREVOTE quorum proof. Results are evidence-only.
"""
import base64
import hashlib
import json

from mg_chain_crypto import (
    BadSignatureError, MalformedPointError, NIST256p, SigningKey,
    UnexpectedDER, VerifyingKey, util,
)
from mg_chain_consensus_votes_v2 import (
    CHAIN_ID, NETWORK, PROTOCOL_VERSION, validator_id_v2,
)
from mg_chain_lock_proofs_v2 import V2LockProofError, verify_v2_lock_proof

DOMAIN = b"MG-CHAIN-ROUND-CHANGE-v2\x00"
FIELDS = {
    "network", "chain_id", "protocol_version", "height", "new_round",
    "validator_id", "lock", "signature",
}


class V2RoundChangeError(ValueError):
    """Invalid v2 round-change evidence."""


def _validate_lock(lock, new_round):
    if lock is None:
        return
    if not isinstance(lock, dict) or set(lock) != {
        "round", "block_hash", "parent_hash"
    }:
        raise V2RoundChangeError("Malformed v2 lock summary")
    if type(lock["round"]) is not int or lock["round"] < 0:
        raise V2RoundChangeError("Lock round must be non-negative")
    if lock["round"] >= new_round:
        raise V2RoundChangeError("Lock round must be below destination round")
    for field in ("block_hash", "parent_hash"):
        value = lock[field]
        if (not isinstance(value, str) or len(value) != 64
                or any(ch not in "0123456789abcdef" for ch in value)):
            raise V2RoundChangeError("Lock hashes must be lowercase 32-byte hex")


def _unsigned(height, new_round, identity, lock):
    return {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "height": height,
        "new_round": new_round,
        "validator_id": identity,
        "lock": lock,
    }


def _payload(message):
    body = {key: message[key] for key in (
        "network", "chain_id", "protocol_version", "height", "new_round",
        "validator_id", "lock",
    )}
    return DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")


def sign_v2_round_change(signing_key, *, height, new_round, lock=None):
    """Sign one v2 round-change report; this does not change any lock."""
    if type(height) is not int or height < 1:
        raise V2RoundChangeError("Height must be positive")
    if type(new_round) is not int or new_round < 1:
        raise V2RoundChangeError("Destination round must be positive")
    _validate_lock(lock, new_round)
    if not isinstance(signing_key, SigningKey) or signing_key.curve != NIST256p:
        raise V2RoundChangeError("P-256 signing key required")
    identity = validator_id_v2(signing_key.get_verifying_key().to_der())
    message = _unsigned(height, new_round, identity, lock)
    message["signature"] = base64.b64encode(signing_key.sign(
        _payload(message), hashfunc=hashlib.sha256,
        sigencode=util.sigencode_der,
    )).decode("ascii")
    return message


def verify_v2_round_change(message, public_key_der):
    """Verify one exact v2 round-change report and its signature."""
    if not isinstance(message, dict) or set(message) != FIELDS:
        raise V2RoundChangeError("Malformed v2 round-change message")
    if (message["network"] != NETWORK
            or type(message["chain_id"]) is not int
            or message["chain_id"] != CHAIN_ID
            or type(message["protocol_version"]) is not int
            or message["protocol_version"] != PROTOCOL_VERSION):
        raise V2RoundChangeError("Network, chain, or protocol mismatch")
    if type(message["height"]) is not int or message["height"] < 1:
        raise V2RoundChangeError("Height must be positive")
    if type(message["new_round"]) is not int or message["new_round"] < 1:
        raise V2RoundChangeError("Destination round must be positive")
    _validate_lock(message["lock"], message["new_round"])
    try:
        key = VerifyingKey.from_der(public_key_der)
        if key.curve != NIST256p or key.to_der() != public_key_der:
            raise V2RoundChangeError("Canonical P-256 public key required")
        identity = validator_id_v2(public_key_der)
        if message["validator_id"] != identity:
            raise V2RoundChangeError("Validator identity mismatch")
        signature = base64.b64decode(message["signature"], validate=True)
        key.verify(signature, _payload(message), hashfunc=hashlib.sha256,
                   sigdecode=util.sigdecode_der)
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError,
            BadSignatureError) as error:
        if isinstance(error, V2RoundChangeError):
            raise
        raise V2RoundChangeError("Invalid v2 round-change signature") from error
    return True


def verify_v2_round_change_certificate(
    messages, validator_public_keys, *, height, new_round,
    lock_proofs_by_validator,
):
    """Verify a v2 round-change quorum and all attached lock proofs.

    lock_proofs_by_validator must contain exactly one v2 PREVOTE quorum proof
    for every non-null lock report. Conflicting highest-round targets are
    marked ambiguous. No proposal selection, unlock, signing, or commit occurs.
    """
    if not isinstance(validator_public_keys, dict) or len(validator_public_keys) < 4:
        raise V2RoundChangeError("A v2 validator set of at least four is required")
    if (len(validator_public_keys) - 1) % 3 != 0:
        raise V2RoundChangeError("Validator set must satisfy N = 3f + 1")
    if type(height) is not int or height < 1:
        raise V2RoundChangeError("Height must be positive")
    if type(new_round) is not int or new_round < 1:
        raise V2RoundChangeError("Destination round must be positive")
    if not isinstance(messages, list):
        raise V2RoundChangeError("Certificate messages must be a list")
    if not isinstance(lock_proofs_by_validator, dict):
        raise V2RoundChangeError("Lock proofs must be a validator mapping")

    seen = set()
    reports = []
    for message in messages:
        if not isinstance(message, dict):
            raise V2RoundChangeError("Malformed certificate entry")
        identity = message.get("validator_id")
        public_key = validator_public_keys.get(identity)
        if public_key is None:
            raise V2RoundChangeError("Unknown v2 round-change signer")
        try:
            verify_v2_round_change(message, public_key)
        except V2RoundChangeError as error:
            raise V2RoundChangeError("Invalid v2 round-change message") from error
        if message["height"] != height or message["new_round"] != new_round:
            raise V2RoundChangeError("Certificate target mismatch")
        if identity in seen:
            raise V2RoundChangeError("Duplicate round-change signer")
        seen.add(identity)
        reports.append({"validator_id": identity, "lock": message["lock"]})

    quorum = 2 * ((len(validator_public_keys) - 1) // 3) + 1
    if len(seen) < quorum:
        raise V2RoundChangeError("Round-change quorum not reached")

    required_proofs = {
        item["validator_id"] for item in reports if item["lock"] is not None
    }
    if set(lock_proofs_by_validator) != required_proofs:
        raise V2RoundChangeError(
            "Every non-null lock report requires exactly one proof"
        )

    verified = []
    for report in reports:
        identity, lock = report["validator_id"], report["lock"]
        if lock is None:
            continue
        try:
            proof = lock_proofs_by_validator[identity]
            result = verify_v2_lock_proof(
                proof, validator_public_keys, height=height,
                round_number=lock["round"], block_hash=lock["block_hash"],
                parent_hash=lock["parent_hash"],
            )
        except V2LockProofError as error:
            raise V2RoundChangeError(
                "Invalid v2 PREVOTE lock proof"
            ) from error
        proof_signers = {
            vote["validator_id"] for vote in proof["prevotes"]
        }
        if identity not in proof_signers:
            raise V2RoundChangeError(
                "Lock proof omits the validator reporting that lock"
            )
        verified.append({
            "validator_id": identity, "round": result["round"],
            "block_hash": result["block_hash"],
            "parent_hash": result["parent_hash"],
        })

    if not verified:
        highest_lock, ambiguous = None, False
        status = "VERIFIED_V2_ROUND_CHANGE_WITHOUT_LOCK_PROOFS"
    else:
        highest_round = max(item["round"] for item in verified)
        highest = [item for item in verified if item["round"] == highest_round]
        targets = {
            (item["block_hash"], item["parent_hash"]) for item in highest
        }
        ambiguous = len(targets) != 1
        if ambiguous:
            highest_lock = None
            status = "VERIFIED_V2_LOCK_EVIDENCE_AMBIGUOUS"
        else:
            block_hash, parent_hash = next(iter(targets))
            highest_lock = {
                "round": highest_round, "block_hash": block_hash,
                "parent_hash": parent_hash,
            }
            status = "VERIFIED_V2_ROUND_CHANGE_EVIDENCE_ONLY"

    return {
        "valid": True, "height": height, "new_round": new_round,
        "signer_count": len(seen), "quorum_required": quorum,
        "verified_lock_count": len(verified),
        "highest_lock": highest_lock, "ambiguous": ambiguous,
        "unlocked": False, "committed": False, "finalized": False,
        "canonical_chain_changed": False, "status": status,
    }
