"""Bounded sequential batch verification for MG-CHAIN block synchronization.

This module validates received block batches against a trusted starting state.
It stages verified results in memory only: it does not persist, commit, finalize,
select a fork, or change a canonical chain tip.
"""
import copy
import json

from mg_chain_pipeline import PipelineError, validate_and_stage_block

MAX_SYNC_BLOCKS = 32
MAX_SYNC_BATCH_BYTES = 8 * 1024 * 1024
MAX_ROUND = 1_000_000


class BlockSyncError(ValueError):
    """Raised when a received synchronization batch is invalid."""


def _encoded_size(value):
    try:
        return len(json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii"))
    except (TypeError, ValueError, RecursionError) as error:
        raise BlockSyncError("Sync batch is not bounded canonical JSON data") from error


def validate_block_batch(
    entries, validator_public_keys, parent_state, *,
    start_height, start_parent_hash,
):
    """Verify a contiguous batch and return staged states, never a chain commit.

    Each entry is exactly {"block": ..., "votes": [...], "round": int}.
    The caller must supply a trusted parent state/hash and validator set.
    """
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_SYNC_BLOCKS:
        raise BlockSyncError("Sync batch must contain 1 to 32 blocks")
    if _encoded_size(entries) > MAX_SYNC_BATCH_BYTES:
        raise BlockSyncError("Sync batch exceeds maximum encoded size")
    if type(start_height) is not int or start_height < 1:
        raise BlockSyncError("Invalid starting height")
    if (not isinstance(start_parent_hash, str) or len(start_parent_hash) != 64
            or any(ch not in "0123456789abcdef" for ch in start_parent_hash)):
        raise BlockSyncError("Invalid starting parent hash")
    if not isinstance(validator_public_keys, dict) or not validator_public_keys:
        raise BlockSyncError("Trusted validator set is required")

    working_state = copy.deepcopy(parent_state)
    expected_height = start_height
    expected_parent_hash = start_parent_hash
    staged = []

    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != {"block", "votes", "round"}:
            raise BlockSyncError("Malformed sync entry at index " + str(index))
        round_number = entry["round"]
        if type(round_number) is not int or not 0 <= round_number <= MAX_ROUND:
            raise BlockSyncError("Invalid consensus round at index " + str(index))
        try:
            result = validate_and_stage_block(
                entry["block"], entry["votes"], validator_public_keys,
                working_state,
                expected_height=expected_height,
                expected_parent_hash=expected_parent_hash,
                round_number=round_number,
            )
        except (PipelineError, KeyError, TypeError) as error:
            raise BlockSyncError(
                "Block batch rejected at height " + str(expected_height)
                + ": " + str(error)
            ) from error

        staged.append({
            "height": result["height"],
            "block_hash": result["block_hash"],
            "state_root": result["candidate_state_root"],
            "transaction_count": result["transaction_count"],
            "signature_quorum_verified": True,
            "state_execution_verified": True,
            "candidate_state": result["candidate_state"],
            "committed": False,
            "finalized": False,
        })
        working_state = result["candidate_state"]
        expected_height += 1
        expected_parent_hash = result["block_hash"]

    return {
        "valid": True,
        "network": "MG-CHAIN",
        "chain_id": 7737005,
        "start_height": start_height,
        "end_height": expected_height - 1,
        "blocks_verified": len(staged),
        "last_block_hash": expected_parent_hash,
        "candidate_state": working_state,
        "staged_blocks": staged,
        "persisted": False,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
        "fork_choice_performed": False,
    }
