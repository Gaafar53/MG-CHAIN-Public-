"""MG-CHAIN experimental vote-certificate signature verifier.

This module checks signatures and quorum evidence for one configured validator
set. A valid certificate is NOT a block commit, consensus finality, or proof
that validators are independently operated. It never changes chain state.
"""
import base64
import hashlib
import json
import re

from mg_chain_crypto import BadSignatureError, NIST256p, SigningKey, VerifyingKey, util
from mg_chain_crypto import UnexpectedDER
from mg_chain_crypto import MalformedPointError

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
VOTE_DOMAIN = b"MG-CHAIN-CONSENSUS-VOTE-v1\x00"
MAX_VALIDATORS = 1000
MAX_VOTES = 1000
MAX_PUBLIC_KEY_DER_BYTES = 1024
MAX_SIGNATURE_B64_CHARS = 256
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
PEER_ID_RE = re.compile(r"^mgp1-[0-9a-f]{64}$")
VOTE_FIELDS = {
    "network", "chain_id", "height", "round", "block_hash",
    "parent_hash", "validator_id", "signature",
}


class CertificateError(ValueError):
    """Raised when validator configuration or certificate evidence is invalid."""


def validator_id(public_key_der):
    if (not isinstance(public_key_der, bytes) or not public_key_der
            or len(public_key_der) > MAX_PUBLIC_KEY_DER_BYTES):
        raise CertificateError("Public key must be bounded non-empty DER bytes")
    try:
        key = VerifyingKey.from_der(public_key_der)
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError) as error:
        raise CertificateError("Invalid DER public key") from error
    if key.curve != NIST256p or key.to_der() != public_key_der:
        raise CertificateError("Public key must be canonical P-256 DER")
    return "mgp1-" + hashlib.sha256(public_key_der).hexdigest()


def _payload(height, round_number, block_hash, parent_hash, identity):
    if isinstance(height, bool) or not isinstance(height, int) or height < 1:
        raise CertificateError("Invalid block height")
    if isinstance(round_number, bool) or not isinstance(round_number, int) or round_number < 0:
        raise CertificateError("Invalid round")
    if (not isinstance(block_hash, str) or not HASH_RE.fullmatch(block_hash)
            or not isinstance(parent_hash, str) or not HASH_RE.fullmatch(parent_hash)):
        raise CertificateError("Block hashes must be 32-byte lowercase hexadecimal values")
    if not isinstance(identity, str) or not PEER_ID_RE.fullmatch(identity):
        raise CertificateError("Invalid validator identity")
    body = {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "height": height,
        "round": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "validator_id": identity,
    }
    return VOTE_DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def sign_vote(signing_key, *, height, round_number, block_hash, parent_hash):
    """Create a vote for tests or controlled experiments; not a commit operation."""
    if not isinstance(signing_key, SigningKey) or signing_key.curve != NIST256p:
        raise CertificateError("Validator key must use P-256")
    identity = validator_id(signing_key.get_verifying_key().to_der())
    signature = signing_key.sign(
        _payload(height, round_number, block_hash, parent_hash, identity),
        hashfunc=hashlib.sha256,
        sigencode=util.sigencode_der,
    )
    return {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "height": height,
        "round": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "validator_id": identity,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def quorum_size(validator_count):
    if isinstance(validator_count, bool) or not isinstance(validator_count, int) or validator_count < 1:
        raise CertificateError("Validator set must not be empty")
    return (2 * validator_count) // 3 + 1


def verify_certificate(votes, validator_public_keys, *, height, round_number,
                       block_hash, parent_hash):
    """Verify >=2/3+1 distinct configured validator signatures.

    validator_public_keys maps each expected mgp1 Peer ID to DER public-key bytes.
    The return value is evidence only: finalized and canonical_chain_changed
    are always false.
    """
    if (not isinstance(validator_public_keys, dict) or not validator_public_keys
            or len(validator_public_keys) > MAX_VALIDATORS):
        raise CertificateError("Configured validator set is required and must be within limits")
    if not isinstance(votes, list) or len(votes) > MAX_VOTES:
        raise CertificateError("Votes must be a list within configured limits")
    if len(votes) > len(validator_public_keys):
        raise CertificateError("Vote count cannot exceed configured validator count")
    # Validate target fields before processing attacker-controlled vote objects.
    _payload(height, round_number, block_hash, parent_hash, "mgp1-" + ("0" * 64))
    quorum = quorum_size(len(validator_public_keys))

    for identity, der in validator_public_keys.items():
        if (not isinstance(identity, str) or not PEER_ID_RE.fullmatch(identity)
                or not isinstance(der, bytes) or len(der) > MAX_PUBLIC_KEY_DER_BYTES):
            raise CertificateError("Invalid configured validator entry")
        try:
            key = VerifyingKey.from_der(der)
        except (ValueError, TypeError) as error:
            raise CertificateError("Invalid configured public key") from error
        if key.curve != NIST256p or key.to_der() != der or validator_id(der) != identity:
            raise CertificateError("Configured validator ID/key mismatch")

    seen = set()
    for vote in votes:
        if not isinstance(vote, dict) or set(vote) != VOTE_FIELDS:
            raise CertificateError("Malformed vote")
        identity = vote["validator_id"]
        if not isinstance(identity, str) or identity not in validator_public_keys:
            raise CertificateError("Vote from unconfigured validator")
        if identity in seen:
            raise CertificateError("Duplicate validator vote")
        if (vote["network"] != NETWORK or type(vote["chain_id"]) is not int
                or vote["chain_id"] != CHAIN_ID
                or type(vote["height"]) is not int or vote["height"] != height
                or type(vote["round"]) is not int or vote["round"] != round_number
                or vote["block_hash"] != block_hash
                or vote["parent_hash"] != parent_hash
                or not isinstance(vote["signature"], str)
                or len(vote["signature"]) > MAX_SIGNATURE_B64_CHARS):
            raise CertificateError("Vote does not match certificate target")
        try:
            signature = base64.b64decode(vote["signature"], validate=True)
            VerifyingKey.from_der(validator_public_keys[identity]).verify(
                signature,
                _payload(height, round_number, block_hash, parent_hash, identity),
                hashfunc=hashlib.sha256,
                sigdecode=util.sigdecode_der,
            )
        except (ValueError, TypeError, BadSignatureError) as error:
            raise CertificateError("Invalid validator signature") from error
        seen.add(identity)

    if len(seen) < quorum:
        raise CertificateError("Insufficient validator quorum")
    return {
        "valid": True,
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "height": height,
        "round": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "valid_votes": len(seen),
        "validator_count": len(validator_public_keys),
        "quorum_required": quorum,
        "finalized": False,
        "canonical_chain_changed": False,
    }
