"""Protocol-v4 certificate verification; evidence only, never block finality."""
from mg_chain_consensus_votes_v4 import (
    CHAIN_ID, NETWORK, PROTOCOL_VERSION, V4VoteError,
    validator_set_hash_v4, verify_vote_v4,
)


class V4CertificateError(ValueError):
    """Malformed, mismatched, or insufficient V4 certificate evidence."""


def verify_v4_phase_certificate(
    votes, validator_public_keys, *, expected_validator_set_epoch,
    phase, height, round_number, block_hash, parent_hash,
):
    """Verify a distinct-signer quorum for one exact V4 phase and target."""
    if type(expected_validator_set_epoch) is not int or expected_validator_set_epoch < 0:
        raise V4CertificateError("Invalid expected V4 validator-set epoch")
    if not isinstance(phase, str) or phase not in {"PREVOTE", "PRECOMMIT"}:
        raise V4CertificateError("Unsupported V4 certificate phase")
    if type(height) is not int or height < 1:
        raise V4CertificateError("Certificate height must be positive")
    if type(round_number) is not int or round_number < 0:
        raise V4CertificateError("Certificate round must be non-negative")
    for label, value in (("block", block_hash), ("parent", parent_hash)):
        if (not isinstance(value, str) or len(value) != 64
                or any(ch not in "0123456789abcdef" for ch in value)):
            raise V4CertificateError(f"Invalid {label} hash")
    if not isinstance(validator_public_keys, dict):
        raise V4CertificateError("A V4 validator set is required")
    if not isinstance(votes, list):
        raise V4CertificateError("V4 certificate votes must be a list")
    if len(votes) > len(validator_public_keys):
        raise V4CertificateError("Certificate has more votes than active V4 validators")

    try:
        set_hash = validator_set_hash_v4(
            expected_validator_set_epoch, validator_public_keys)
    except V4VoteError as error:
        raise V4CertificateError(str(error)) from error

    validator_count = len(validator_public_keys)
    quorum = 2 * ((validator_count - 1) // 3) + 1
    seen = set()
    for vote in votes:
        if not isinstance(vote, dict) or vote.get("phase") != phase:
            raise V4CertificateError("Certificate contains a wrong V4 vote phase")
        identity = vote.get("validator_id")
        if not isinstance(identity, str):
            raise V4CertificateError("Certificate validator identity must be a string")
        if identity in seen:
            raise V4CertificateError("Certificate contains a duplicate validator")
        if (vote.get("network") != NETWORK
                or type(vote.get("chain_id")) is not int
                or vote.get("chain_id") != CHAIN_ID
                or type(vote.get("protocol_version")) is not int
                or vote.get("protocol_version") != PROTOCOL_VERSION
                or vote.get("validator_set_epoch") != expected_validator_set_epoch
                or vote.get("validator_set_hash") != set_hash
                or vote.get("height") != height
                or vote.get("round") != round_number
                or vote.get("block_hash") != block_hash
                or vote.get("parent_hash") != parent_hash):
            raise V4CertificateError("Certificate vote target or validator-set mismatch")
        try:
            verify_vote_v4(
                vote, validator_public_keys,
                expected_validator_set_epoch=expected_validator_set_epoch,
            )
        except V4VoteError as error:
            raise V4CertificateError(str(error)) from error
        seen.add(identity)

    if len(seen) < quorum:
        raise V4CertificateError("Insufficient V4 phase quorum")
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
        "validator_count": validator_count,
        "quorum_required": quorum,
        "status": "VERIFIED_V4_CERTIFICATE_EVIDENCE_ONLY",
        "unlock_authorized": False,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
    }


def verify_v4_precommit_certificate(
    votes, validator_public_keys, *, expected_validator_set_epoch,
    height, round_number, block_hash, parent_hash,
):
    """Verify V4 PRECOMMIT quorum evidence without claiming block finality."""
    return verify_v4_phase_certificate(
        votes, validator_public_keys,
        expected_validator_set_epoch=expected_validator_set_epoch,
        phase="PRECOMMIT", height=height, round_number=round_number,
        block_hash=block_hash, parent_hash=parent_hash,
    )
