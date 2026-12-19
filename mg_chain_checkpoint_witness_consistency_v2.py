"""Cross-witness consistency checks for V2 external checkpoints.

This module compares independently authenticated witness tips. It does not
implement witness storage, monotonic counters, or checkpoint write coordination.
Agreement is evidence of consistency only, not proof of rollback resistance.
"""
from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError
from mg_chain_checkpoint_record_v2 import (
    canonical_checkpoint_record_bytes_v2,
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
)


def verify_checkpoint_witness_consistency_v2(
    checkpoint_record_bytes, witnesses, *,
    expected_chain_id, expected_genesis_hash,
):
    """Require at least two authenticated witnesses to agree with a checkpoint.

    Every configured witness is mandatory: unavailable, uninitialized,
    malformed, or disagreeing witnesses fail closed. The witness interfaces
    must be independently authenticated by their concrete adapters.
    """
    if not isinstance(witnesses, (list, tuple)) or len(witnesses) < 2:
        raise V2CheckpointProviderError(
            "At least two independently administered checkpoint witnesses are required"
        )

    candidate = parse_checkpoint_record_json_v2(
        checkpoint_record_bytes,
        expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    candidate_bytes = canonical_checkpoint_record_bytes_v2(
        candidate, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )

    for index, witness in enumerate(witnesses):
        read_current = getattr(witness, "read_current_authenticated", None)
        if not callable(read_current):
            raise V2CheckpointProviderError(
                f"Checkpoint witness {index} lacks authenticated read capability"
            )
        try:
            raw = read_current()
        except Exception as error:
            raise V2CheckpointProviderError(
                f"Checkpoint witness {index} read failed"
            ) from error
        if raw is None:
            raise V2CheckpointProviderError(
                f"Checkpoint witness {index} is not bootstrapped"
            )
        try:
            record = parse_checkpoint_record_json_v2(
                raw, expected_chain_id=expected_chain_id,
                expected_genesis_hash=expected_genesis_hash,
            )
            canonical = canonical_checkpoint_record_bytes_v2(
                record, expected_chain_id=expected_chain_id,
                expected_genesis_hash=expected_genesis_hash,
            )
        except Exception as error:
            raise V2CheckpointProviderError(
                f"Checkpoint witness {index} returned an invalid record"
            ) from error
        if canonical != candidate_bytes:
            raise V2CheckpointProviderError(
                f"Checkpoint witness {index} disagrees with the proposed trusted checkpoint"
            )

    return {
        "witnesses_agree": True,
        "witness_count": len(witnesses),
        "sequence": candidate["sequence"],
        "height": candidate["height"],
        "record_hash": checkpoint_record_hash_v2(
            candidate, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        ),
        "independent_rollback_resistance_established": False,
        "finalized": False,
    }
