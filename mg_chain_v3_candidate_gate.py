"""Join V3 block execution validation with signed epoch/round quorum evidence.

This is a local candidate gate only. It never commits or finalizes a block.
"""
from mg_chain_block_v3 import (
    V3BlockExecutionError, validate_block_execution_v3,
)
from mg_chain_epoch_round_commit_evidence_v3 import (
    V3EpochRoundEvidenceError, verify_v3_epoch_round_commit_evidence,
)


class V3CandidateGateError(ValueError):
    """V3 block execution or consensus evidence did not validate."""


def verify_v3_candidate_gate(
    block, parent_state, *, expected_height, expected_parent_hash,
    transition_journal, prevote_votes, precommit_votes,
    round_change_messages=None, trusted_initial_epoch,
    trusted_initial_validator_public_keys,
    expected_initial_validator_set_hash, expected_history_head_hash,
):
    try:
        execution = validate_block_execution_v3(
            block, parent_state, expected_height=expected_height,
            expected_parent_hash=expected_parent_hash,
        )
        evidence = verify_v3_epoch_round_commit_evidence(
            transition_journal,
            height=block["height"], round_number=block["round"],
            block_hash=execution["block_hash"],
            parent_hash=execution["parent_hash"],
            prevote_votes=prevote_votes, precommit_votes=precommit_votes,
            round_change_messages=round_change_messages,
            trusted_initial_epoch=trusted_initial_epoch,
            trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
            expected_initial_validator_set_hash=expected_initial_validator_set_hash,
            expected_history_head_hash=expected_history_head_hash,
        )
    except (V3BlockExecutionError, V3EpochRoundEvidenceError) as error:
        raise V3CandidateGateError("V3 candidate gate rejected: " + str(error)) from error
    return {
        "valid": True,
        "block_hash": execution["block_hash"],
        "state_root": execution["state_root"],
        "execution": execution["execution"],
        "consensus_evidence": evidence,
        "status": "V3_EXECUTION_AND_QUORUM_EVIDENCE_VERIFIED_ONLY",
        "proposal_authorized": False,
        "signing_authorized": False,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
    }
