"""Portable verification of a durable-lock proof (experimental).

A lock proof is a target plus a distinct-validator PREVOTE quorum. This module
only verifies evidence; it does not change locks, authorize proposals, unlock,
commit blocks, or establish finality.
"""
from mg_chain_consensus import ValidatorSet
from mg_chain_consensus_votes import verify_phase_vote, PhaseVoteError

class LockProofError(ValueError):
    """Malformed or invalid lock proof."""

def verify_lock_proof(proof, validator_set, *, height=None, round_number=None,
                      block_hash=None, parent_hash=None):
    """Verify an exact PREVOTE quorum proof and optionally bind an expected target."""
    if not isinstance(validator_set, ValidatorSet):
        raise LockProofError("A validated fixed validator set is required")
    if not isinstance(proof, dict) or set(proof) != {
        "height", "round", "block_hash", "parent_hash", "prevotes"
    }:
        raise LockProofError("Malformed lock proof")
    h, rnd = proof["height"], proof["round"]
    bh, ph, votes = (proof["block_hash"], proof["parent_hash"],
                     proof["prevotes"])
    if type(h) is not int or h < 1:
        raise LockProofError("Lock proof height must be positive")
    if type(rnd) is not int or rnd < 0:
        raise LockProofError("Lock proof round must be non-negative")
    for label, value in (("block", bh), ("parent", ph)):
        if (not isinstance(value, str) or len(value) != 64
                or any(ch not in "0123456789abcdef" for ch in value)):
            raise LockProofError(f"Invalid {label} hash")
    expected = {
        "height": height, "round": round_number,
        "block_hash": block_hash, "parent_hash": parent_hash,
    }
    actual = {"height": h, "round": rnd, "block_hash": bh,
              "parent_hash": ph}
    for key, value in expected.items():
        if value is not None and actual[key] != value:
            raise LockProofError(f"Lock proof {key} mismatch")
    if not isinstance(votes, list):
        raise LockProofError("Lock proof PREVOTE collection must be a list")
    seen = set()
    for vote in votes:
        if not isinstance(vote, dict) or vote.get("phase") != "PREVOTE":
            raise LockProofError("Lock proof must contain PREVOTE messages only")
        identity = vote.get("validator_id")
        try:
            public_key = validator_set.public_key(identity)
            verify_phase_vote(vote, public_key)
        except Exception as error:
            raise LockProofError("Invalid or unknown PREVOTE signer") from error
        if (vote["height"] != h or vote["round"] != rnd
                or vote["block_hash"] != bh or vote["parent_hash"] != ph):
            raise LockProofError("PREVOTE target does not match lock proof")
        if identity in seen:
            raise LockProofError("Duplicate PREVOTE signer")
        seen.add(identity)
    if len(seen) < validator_set.quorum:
        raise LockProofError("PREVOTE quorum not reached")
    return {
        "valid": True, "height": h, "round": rnd,
        "block_hash": bh, "parent_hash": ph,
        "signer_count": len(seen),
        "quorum_required": validator_set.quorum,
        "status": "VERIFIED_LOCK_PROOF_ONLY",
    }
