"""Protocol-v3 phase-certificate verification, evidence only.

Certificates are bound to one explicit validator-set epoch/hash and one exact
vote target. This module never commits, unlocks, persists, or changes chain tip.
"""
from mg_chain_consensus_votes_v3 import (
    CHAIN_ID, NETWORK, PROTOCOL_VERSION, V3VoteError,
    validator_set_hash_v3, verify_vote_v3,
)


class V3CertificateError(ValueError):
    """Malformed, mismatched, or insufficient protocol-v3 certificate."""


def verify_v3_phase_certificate(
    votes, validator_public_keys, *, expected_validator_set_epoch,
    phase, height, round_number, block_hash, parent_hash,
):
    """Verify a distinct-signer quorum for one exact V3 phase and target."""
    if type(expected_validator_set_epoch) is not int or expected_validator_set_epoch < 0:
        raise V3CertificateError("Invalid expected validator-set epoch")
    if not isinstance(phase, str) or phase not in {"PREVOTE", "PRECOMMIT"}:
        raise V3CertificateError("Unsupported V3 certificate phase")
    if type(height) is not int or height < 1:
        raise V3CertificateError("Certificate height must be positive")
    if type(round_number) is not int or round_number < 0:
        raise V3CertificateError("Certificate round must be non-negative")
    for label, value in (("block", block_hash), ("parent", parent_hash)):
        if (not isinstance(value, str) or len(value) != 64
                or any(ch not in "0123456789abcdef" for ch in value)):
            raise V3CertificateError(f"Invalid {label} hash")
    if not isinstance(validator_public_keys, dict) or len(validator_public_keys) < 4:
        raise V3CertificateError("A V3 validator set of at least four is required")
    if (len(validator_public_keys) - 1) % 3 != 0:
        raise V3CertificateError("V3 validator set must satisfy N = 3f + 1")
    if not isinstance(votes, list):
        raise V3CertificateError("V3 certificate votes must be a list")
    if len(votes) > len(validator_public_keys):
        raise V3CertificateError("Certificate has more votes than active validators")

    try:
        set_hash = validator_set_hash_v3(
            expected_validator_set_epoch, validator_public_keys)
    except V3VoteError as error:
        raise V3CertificateError(str(error)) from error

    quorum = 2 * ((len(validator_public_keys) - 1) // 3) + 1
    seen = set()
    for vote in votes:
        if not isinstance(vote, dict) or vote.get("phase") != phase:
            raise V3CertificateError("Certificate contains a wrong vote phase")
        identity = vote.get("validator_id")
        if not isinstance(identity, str):
            raise V3CertificateError("Certificate validator identity must be a string")
        if identity in seen:
            raise V3CertificateError("Certificate contains a duplicate validator")
        if (vote.get("network") != NETWORK
                or vote.get("chain_id") != CHAIN_ID
                or vote.get("protocol_version") != PROTOCOL_VERSION
                or vote.get("validator_set_epoch") != expected_validator_set_epoch
                or vote.get("validator_set_hash") != set_hash
                or vote.get("height") != height
                or vote.get("round") != round_number
                or vote.get("block_hash") != block_hash
                or vote.get("parent_hash") != parent_hash):
            raise V3CertificateError("Certificate vote target or validator-set mismatch")
        try:
            verify_vote_v3(
                vote, validator_public_keys,
                expected_validator_set_epoch=expected_validator_set_epoch)
        except V3VoteError as error:
            raise V3CertificateError(str(error)) from error
        seen.add(identity)

    if len(seen) < quorum:
        raise V3CertificateError("Insufficient V3 phase quorum")
    return {
        "valid": True,
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "validator_set_epoch": expected_validator_set_epoch,
        "validator_set_hash": set_hash,
        "phase": phase,
        "height": height,
        "round": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "valid_votes": len(seen),
        "validator_count": len(validator_public_keys),
        "quorum_required": quorum,
        "status": "VERIFIED_V3_CERTIFICATE_EVIDENCE_ONLY",
        "unlock_authorized": False,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
    }


def verify_v3_precommit_certificate(
    votes, validator_public_keys, *, expected_validator_set_epoch,
    height, round_number, block_hash, parent_hash,
):
    """Verify PRECOMMIT quorum evidence without claiming block finality."""
    return verify_v3_phase_certificate(
        votes, validator_public_keys,
        expected_validator_set_epoch=expected_validator_set_epoch,
        phase="PRECOMMIT", height=height, round_number=round_number,
        block_hash=block_hash, parent_hash=parent_hash,
    )
