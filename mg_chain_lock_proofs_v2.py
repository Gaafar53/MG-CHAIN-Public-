"""Protocol-v2 PREVOTE quorum lock-proof evidence.

This module verifies portable signed evidence only. It does not attest that a
validator persisted a local lock, alter durable state, authorize an unlock,
select a proposal, commit a block, or establish finality.
"""
from mg_chain_consensus_votes_v2 import V2VoteError, verify_v2_vote


class V2LockProofError(ValueError):
    """Malformed, mismatched, or insufficient protocol-v2 lock evidence."""


def verify_v2_lock_proof(
    proof, validator_public_keys, *, height=None, round_number=None,
    block_hash=None, parent_hash=None,
):
    """Verify an exact v2 PREVOTE quorum proof and optional expected target."""
    if not isinstance(validator_public_keys, dict) or len(validator_public_keys) < 4:
        raise V2LockProofError("A v2 validator set of at least four is required")
    if (len(validator_public_keys) - 1) % 3 != 0:
        raise V2LockProofError("V2 validator set must satisfy N = 3f + 1")
    if not isinstance(proof, dict) or set(proof) != {
        "height", "round", "block_hash", "parent_hash", "prevotes"
    }:
        raise V2LockProofError("Malformed v2 lock proof")

    h, rnd = proof["height"], proof["round"]
    bh, ph, votes = (
        proof["block_hash"], proof["parent_hash"], proof["prevotes"]
    )
    if type(h) is not int or h < 1:
        raise V2LockProofError("Lock proof height must be positive")
    if type(rnd) is not int or rnd < 0:
        raise V2LockProofError("Lock proof round must be non-negative")
    for label, value in (("block", bh), ("parent", ph)):
        if (not isinstance(value, str) or len(value) != 64
                or any(ch not in "0123456789abcdef" for ch in value)):
            raise V2LockProofError(f"Invalid {label} hash")

    expected = {
        "height": height, "round": round_number,
        "block_hash": block_hash, "parent_hash": parent_hash,
    }
    actual = {"height": h, "round": rnd, "block_hash": bh, "parent_hash": ph}
    for field, value in expected.items():
        if value is not None and actual[field] != value:
            raise V2LockProofError(f"Lock proof {field} mismatch")

    if not isinstance(votes, list):
        raise V2LockProofError("V2 lock proof PREVOTE collection must be a list")
    seen = set()
    for vote in votes:
        if not isinstance(vote, dict) or vote.get("phase") != "PREVOTE":
            raise V2LockProofError("V2 lock proof must contain PREVOTE votes only")
        identity = vote.get("validator_id")
        public_key = validator_public_keys.get(identity)
        if public_key is None:
            raise V2LockProofError("Unknown v2 lock-proof validator")
        if identity in seen:
            raise V2LockProofError("Duplicate v2 lock-proof signer")
        if (vote.get("height") != h or vote.get("round") != rnd
                or vote.get("block_hash") != bh
                or vote.get("parent_hash") != ph):
            raise V2LockProofError("V2 PREVOTE target does not match lock proof")
        try:
            verify_v2_vote(vote, public_key)
        except V2VoteError as error:
            raise V2LockProofError(str(error)) from error
        seen.add(identity)

    quorum = 2 * ((len(validator_public_keys) - 1) // 3) + 1
    if len(seen) < quorum:
        raise V2LockProofError("V2 PREVOTE lock-proof quorum not reached")
    return {
        "valid": True,
        "height": h,
        "round": rnd,
        "block_hash": bh,
        "parent_hash": ph,
        "signer_count": len(seen),
        "quorum_required": quorum,
        "status": "VERIFIED_V2_LOCK_PROOF_EVIDENCE_ONLY",
        "unlock_authorized": False,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
    }
