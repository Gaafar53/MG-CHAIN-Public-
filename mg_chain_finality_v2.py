"""Protocol-v2 phase certificate verification helpers.

This module verifies a quorum of same-target PRECOMMIT messages. Verification
is evidence only: it does not mutate a chain, persist a tip, unlock a height,
or claim that the v2 round-change safety rules have been satisfied.
"""
from mg_chain_consensus_votes_v2 import V2VoteError, verify_v2_vote


class V2FinalityEvidenceError(ValueError):
    """Invalid or insufficient v2 phase evidence."""


def verify_v2_phase_quorum(
    votes, validator_public_keys, *, phase, height, round_number,
    block_hash, parent_hash,
):
    """Verify distinct configured votes for one exact phase and target."""
    if phase not in {"PREVOTE", "PRECOMMIT"}:
        raise V2FinalityEvidenceError("Unsupported v2 certificate phase")
    if not isinstance(validator_public_keys, dict) or len(validator_public_keys) < 4:
        raise V2FinalityEvidenceError("A v2 validator set of at least four is required")
    if (len(validator_public_keys) - 1) % 3 != 0:
        raise V2FinalityEvidenceError("V2 validator set must satisfy N = 3f + 1")
    if not isinstance(votes, list):
        raise V2FinalityEvidenceError("V2 certificate votes must be a list")

    quorum = 2 * ((len(validator_public_keys) - 1) // 3) + 1
    seen = set()
    for vote in votes:
        if not isinstance(vote, dict) or vote.get("phase") != phase:
            raise V2FinalityEvidenceError("Certificate contains a wrong vote phase")
        identity = vote.get("validator_id")
        public_key = validator_public_keys.get(identity)
        if public_key is None:
            raise V2FinalityEvidenceError("Certificate contains an unknown validator")
        if identity in seen:
            raise V2FinalityEvidenceError("Certificate contains a duplicate validator")
        if (vote.get("height") != height or vote.get("round") != round_number
                or vote.get("block_hash") != block_hash
                or vote.get("parent_hash") != parent_hash):
            raise V2FinalityEvidenceError("Certificate target mismatch")
        try:
            verify_v2_vote(vote, public_key)
        except V2VoteError as error:
            raise V2FinalityEvidenceError(str(error)) from error
        seen.add(identity)

    if len(seen) < quorum:
        raise V2FinalityEvidenceError("Insufficient v2 phase quorum")
    return {
        "valid": True,
        "phase": phase,
        "height": height,
        "round": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "valid_votes": len(seen),
        "validator_count": len(validator_public_keys),
        "quorum_required": quorum,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
    }


def verify_precommit_certificate_v2(
    votes, validator_public_keys, *, height, round_number, block_hash, parent_hash,
):
    """Verify PRECOMMIT evidence while explicitly not claiming finality."""
    return verify_v2_phase_quorum(
        votes, validator_public_keys, phase="PRECOMMIT", height=height,
        round_number=round_number, block_hash=block_hash, parent_hash=parent_hash,
    )
