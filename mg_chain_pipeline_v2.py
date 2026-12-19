"""Protocol-v2 validation/staging pipeline.

This pipeline wires the already versioned v2 block/state schemas to the v2
signed PREVOTE evidence verifier. It intentionally stages only: a PREVOTE
quorum is evidence for the candidate, not a canonical commit or finality
certificate. Persistence and finality remain separate reviewed milestones.
"""
from mg_chain_state_v2 import V2ValidationError, execute_block_v2, validate_block_v2
from mg_chain_consensus_votes_v2 import (
    V2VoteError, validator_id_v2, verify_v2_vote,
)


class V2PipelineError(ValueError):
    """Raised when a v2 block cannot pass validation and staging."""


def _verify_prevote_quorum(
    votes, validator_public_keys, *, height, round_number, block_hash, parent_hash,
):
    if not isinstance(validator_public_keys, dict) or len(validator_public_keys) < 4:
        raise V2PipelineError("A v2 validator set of at least four is required")
    if (len(validator_public_keys) - 1) % 3 != 0:
        raise V2PipelineError("V2 validator set must satisfy N = 3f + 1")
    if not isinstance(votes, list):
        raise V2PipelineError("V2 PREVOTE evidence must be a list")

    quorum = 2 * ((len(validator_public_keys) - 1) // 3) + 1
    seen = set()
    for vote in votes:
        if not isinstance(vote, dict) or vote.get("phase") != "PREVOTE":
            raise V2PipelineError("Evidence must contain only v2 PREVOTE messages")
        identity = vote.get("validator_id")
        public_key = validator_public_keys.get(identity)
        if public_key is None:
            raise V2PipelineError("PREVOTE signer is not in the v2 validator set")
        if identity in seen:
            raise V2PipelineError("Duplicate v2 PREVOTE signer")
        if (vote.get("height") != height or vote.get("round") != round_number
                or vote.get("block_hash") != block_hash
                or vote.get("parent_hash") != parent_hash):
            raise V2PipelineError("PREVOTE evidence target mismatch")
        try:
            verify_v2_vote(vote, public_key)
        except V2VoteError as error:
            raise V2PipelineError(str(error)) from error
        seen.add(identity)

    if len(seen) < quorum:
        raise V2PipelineError("Insufficient v2 PREVOTE quorum")
    return {
        "valid": True,
        "phase": "PREVOTE",
        "height": height,
        "round": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "valid_votes": len(seen),
        "validator_count": len(validator_public_keys),
        "quorum_required": quorum,
        "committed": False,
        "finalized": False,
    }


def validate_and_stage_block_v2(
    block, votes, validator_public_keys, state, *,
    expected_height, expected_parent_hash, round_number,
):
    """Validate and execute a v2 block without persisting or committing it.

    The proposer must be configured, the block must execute deterministically,
    and the supplied signed PREVOTEs must reach quorum. The return value is a
    candidate only; it never changes canonical chain state.
    """
    try:
        envelope = validate_block_v2(
            block,
            expected_height=expected_height,
            expected_parent_hash=expected_parent_hash,
        )
        if block["proposer_id"] not in validator_public_keys:
            raise V2PipelineError("Block proposer is not in the v2 validator set")
        certificate = _verify_prevote_quorum(
            votes,
            validator_public_keys,
            height=block["height"],
            round_number=round_number,
            block_hash=envelope["block_hash"],
            parent_hash=block["parent_hash"],
        )
        execution = execute_block_v2(
            block,
            state,
            expected_height=expected_height,
            expected_parent_hash=expected_parent_hash,
        )
    except (V2ValidationError, V2PipelineError) as error:
        raise V2PipelineError(str(error)) from error

    return {
        "valid": True,
        "network": "MG-CHAIN",
        "chain_id": 7737005,
        "protocol_version": 2,
        "height": block["height"],
        "block_hash": envelope["block_hash"],
        "certificate": certificate,
        "votes": votes,
        "transaction_count": execution["transaction_count"],
        "candidate_state": execution["state"],
        "candidate_state_root": execution["state_root"],
        "supply_conserved": execution["supply_conserved"],
        "staged": True,
        "committed": False,
        "finalized": False,
        "persisted": False,
        "canonical_chain_changed": False,
    }
