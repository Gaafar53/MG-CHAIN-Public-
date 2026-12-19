"""Fail-closed multi-witness V2 checkpoint advancement and reconciliation.

This coordinates already-authenticated witness adapters. It is not a consensus
quorum, distributed transaction, or rollback-resistant storage implementation.
A partial write is reported explicitly and is never rolled back automatically.
"""
from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError
from mg_chain_checkpoint_record_v2 import (
    V2CheckpointRecordError,
    canonical_checkpoint_record_bytes_v2,
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
    validate_checkpoint_successor_v2,
)


def _canonical_or_none(raw, *, expected_chain_id, expected_genesis_hash):
    if raw is None:
        return None
    record = parse_checkpoint_record_json_v2(
        raw, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    return canonical_checkpoint_record_bytes_v2(
        record, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )


def reconcile_checkpoint_witness_advancement_v2(
    expected_current_record_bytes, candidate_record_bytes, witnesses, *,
    expected_chain_id, expected_genesis_hash,
):
    """Classify all authenticated witness tips without performing any writes.

    Returns COMPLETE, NOT_ADVANCED, PARTIAL, CONFLICT, or UNKNOWN.
    A current-tip read cannot establish historical append events after a witness
    has advanced beyond the candidate; such states are conservatively CONFLICT.
    """
    if not isinstance(witnesses, (list, tuple)) or len(witnesses) < 2:
        raise V2CheckpointProviderError(
            "At least two checkpoint witnesses are required"
        )

    expected = _canonical_or_none(
        expected_current_record_bytes, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    candidate = _canonical_or_none(
        candidate_record_bytes, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    if candidate is None:
        raise V2CheckpointRecordError("Candidate checkpoint cannot be empty")

    states = []
    for index, witness in enumerate(witnesses):
        read_current = getattr(witness, "read_current_authenticated", None)
        if not callable(read_current):
            states.append({"witness_index": index, "state": "UNKNOWN"})
            continue
        try:
            current = _canonical_or_none(
                read_current(), expected_chain_id=expected_chain_id,
                expected_genesis_hash=expected_genesis_hash,
            )
        except Exception:
            states.append({"witness_index": index, "state": "UNKNOWN"})
            continue
        if current == candidate:
            state = "CANDIDATE"
        elif current == expected:
            state = "EXPECTED"
        else:
            state = "CONFLICT"
        states.append({"witness_index": index, "state": state})

    labels = {item["state"] for item in states}
    if "UNKNOWN" in labels:
        status = "UNKNOWN"
    elif "CONFLICT" in labels:
        status = "CONFLICT"
    elif labels == {"CANDIDATE"}:
        status = "COMPLETE"
    elif labels == {"EXPECTED"}:
        status = "NOT_ADVANCED"
    else:
        status = "PARTIAL"

    return {
        "status": status,
        "witness_count": len(witnesses),
        "states": states,
        "all_witnesses_at_candidate": status == "COMPLETE",
        "finalized": False,
        "independent_rollback_resistance_established": False,
    }


def advance_checkpoint_witnesses_v2(
    expected_current_record_bytes, candidate_record_bytes, witnesses, *,
    expected_chain_id, expected_genesis_hash,
):
    """Attempt one sequential multi-witness advancement, then reconcile.

    All witnesses must first agree on the same authenticated prior tip. Writes
    stop at the first false/ambiguous result. The function never compensates by
    rolling back a witness; it reports the observed cross-witness state.
    """
    if not isinstance(witnesses, (list, tuple)) or len(witnesses) < 2:
        raise V2CheckpointProviderError(
            "At least two checkpoint witnesses are required"
        )

    expected = _canonical_or_none(
        expected_current_record_bytes, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    candidate = _canonical_or_none(
        candidate_record_bytes, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    if candidate is None:
        raise V2CheckpointRecordError("Candidate checkpoint cannot be empty")

    candidate_record = parse_checkpoint_record_json_v2(
        candidate, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    if expected is None:
        if candidate_record["sequence"] != 0 or candidate_record["height"] != 0:
            raise V2CheckpointRecordError(
                "An empty witness set accepts only the bootstrap checkpoint"
            )
        expected_sequence = None
        expected_hash = None
    else:
        previous = parse_checkpoint_record_json_v2(
            expected, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
        validated = validate_checkpoint_successor_v2(
            previous, candidate_record, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
        if validated["height"] != previous["height"] + 1:
            raise V2CheckpointRecordError(
                "Witness advancement must cover exactly one next block height"
            )
        expected_sequence = previous["sequence"]
        expected_hash = checkpoint_record_hash_v2(
            previous, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )

    # Complete preflight before the first write: no witness may start from a
    # different tip, and every adapter must expose both required operations.
    for index, witness in enumerate(witnesses):
        read_current = getattr(witness, "read_current_authenticated", None)
        append = getattr(witness, "compare_and_append_authenticated", None)
        if not callable(read_current) or not callable(append):
            raise V2CheckpointProviderError(
                f"Witness {index} lacks authenticated read/append capability"
            )
        try:
            current = _canonical_or_none(
                read_current(), expected_chain_id=expected_chain_id,
                expected_genesis_hash=expected_genesis_hash,
            )
        except Exception as error:
            raise V2CheckpointProviderError(
                f"Witness {index} preflight read failed; no writes attempted"
            ) from error
        if current != expected:
            raise V2CheckpointProviderError(
                f"Witness {index} does not match the common expected checkpoint; no writes attempted"
            )

    attempted = 0
    write_outcome = "CONFIRMED"
    for witness in witnesses:
        attempted += 1
        try:
            result = witness.compare_and_append_authenticated(
                expected_sequence=expected_sequence,
                expected_record_hash=expected_hash,
                next_record_bytes=candidate,
            )
        except Exception:
            write_outcome = "AMBIGUOUS"
            break
        if result is False:
            write_outcome = "CONFLICT"
            break
        if result is not True:
            write_outcome = "INVALID_RESPONSE"
            break

    reconciliation = reconcile_checkpoint_witness_advancement_v2(
        expected, candidate, witnesses,
        expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    return {
        **reconciliation,
        "writes_attempted": attempted,
        "write_outcome": write_outcome,
        "candidate_sequence": candidate_record["sequence"],
        "candidate_height": candidate_record["height"],
        "candidate_record_hash": checkpoint_record_hash_v2(
            candidate_record, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        ),
        "append_confirmed_by_all": (
            write_outcome == "CONFIRMED"
            and reconciliation["status"] == "COMPLETE"
        ),
        "finalized": False,
        "independent_rollback_resistance_established": False,
    }
