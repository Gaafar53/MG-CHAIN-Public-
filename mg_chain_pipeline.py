"""MG-CHAIN experimental block validation and execution pipeline.

Combines envelope validation, configured-validator certificate verification,
and deterministic in-memory state execution. It stages a result only: no
persistence, canonical-chain update, block commit, or consensus finality.
"""
from mg_chain_block import BlockValidationError, validate_block_envelope
from mg_chain_certificate import CertificateError, verify_certificate
from mg_chain_state import StateTransitionError, execute_block


class PipelineError(ValueError):
    """Raised when a proposed block cannot pass the full validation pipeline."""


def validate_and_stage_block(
    block, votes, validator_public_keys, state, *,
    expected_height, expected_parent_hash, round_number,
):
    """Validate a block and return a non-persistent candidate state.

    The proposer must belong to the configured validator set. A valid
    certificate proves only that the supplied signatures meet the configured
    quorum; it does not prove validators are independently operated.
    """
    try:
        envelope = validate_block_envelope(
            block,
            expected_height=expected_height,
            expected_parent_hash=expected_parent_hash,
        )
        if not isinstance(validator_public_keys, dict):
            raise PipelineError("Configured validator set is required")
        if block["proposer_id"] not in validator_public_keys:
            raise PipelineError("Block proposer is not in the configured validator set")

        certificate = verify_certificate(
            votes,
            validator_public_keys,
            height=block["height"],
            round_number=round_number,
            block_hash=envelope["block_hash"],
            parent_hash=block["parent_hash"],
        )
        execution = execute_block(
            block,
            state,
            expected_height=expected_height,
            expected_parent_hash=expected_parent_hash,
        )
    except (BlockValidationError, CertificateError, StateTransitionError) as error:
        raise PipelineError(str(error)) from error

    return {
        "valid": True,
        "network": "MG-CHAIN",
        "chain_id": 7737005,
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
