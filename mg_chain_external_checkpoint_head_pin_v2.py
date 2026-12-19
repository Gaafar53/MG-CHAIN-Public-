"""Verify authenticated checkpoint history against an external trusted head pin.

The pin must be retained and provisioned outside the checkpoint provider's
rollback/failure domain. This module verifies a caller-supplied pin; it does
not store, authenticate, distribute, or make that pin rollback-resistant.
"""
from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError
from mg_chain_checkpoint_record_v2 import (
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
)

_PIN_FIELDS = {"chain_id", "genesis_hash", "sequence", "record_hash"}


def verify_checkpoint_history_against_external_head_pin_v2(
    provider_adapter, trusted_head_pin, *,
    expected_chain_id, expected_genesis_hash,
):
    """Require the provider's complete authenticated history to end at pin.

    trusted_head_pin must be obtained from an independently retained trust
    source. This function deliberately makes no rollback-resistance claim:
    callers remain responsible for the pin's provenance and durable custody.
    """
    if provider_adapter is None:
        raise V2CheckpointProviderError(
            "Authenticated checkpoint provider adapter is required"
        )
    if not isinstance(trusted_head_pin, dict) or set(trusted_head_pin) != _PIN_FIELDS:
        raise V2CheckpointProviderError(
            "External checkpoint head pin has an invalid schema"
        )
    if (type(expected_chain_id) is not int
            or type(trusted_head_pin["chain_id"]) is not int
            or trusted_head_pin["chain_id"] != expected_chain_id):
        raise V2CheckpointProviderError(
            "External checkpoint head pin chain ID mismatch"
        )
    if (not isinstance(expected_genesis_hash, str)
            or trusted_head_pin["genesis_hash"] != expected_genesis_hash):
        raise V2CheckpointProviderError(
            "External checkpoint head pin genesis mismatch"
        )
    sequence = trusted_head_pin["sequence"]
    record_hash = trusted_head_pin["record_hash"]
    if type(sequence) is not int or sequence < 0:
        raise V2CheckpointProviderError(
            "External checkpoint head pin sequence is invalid"
        )
    if (not isinstance(record_hash, str) or len(record_hash) != 64
            or any(character not in "0123456789abcdef" for character in record_hash)):
        raise V2CheckpointProviderError(
            "External checkpoint head pin record hash is invalid"
        )

    try:
        history = provider_adapter.read_history_authenticated()
    except Exception as error:
        raise V2CheckpointProviderError(
            "Could not verify authenticated checkpoint history against external pin"
        ) from error
    if not isinstance(history, (tuple, list)) or not history:
        raise V2CheckpointProviderError(
            "Authenticated checkpoint history is empty"
        )
    if len(history) != sequence + 1:
        raise V2CheckpointProviderError(
            "Checkpoint history length does not match the external head pin"
        )

    records = []
    for expected_sequence, raw in enumerate(history):
        try:
            record = parse_checkpoint_record_json_v2(
                raw,
                expected_chain_id=expected_chain_id,
                expected_genesis_hash=expected_genesis_hash,
            )
        except Exception as error:
            raise V2CheckpointProviderError(
                "Authenticated checkpoint history contains an invalid record"
            ) from error
        if record["sequence"] != expected_sequence:
            raise V2CheckpointProviderError(
                "Authenticated checkpoint history does not start at sequence zero"
            )
        records.append(record)

    latest = records[-1]
    latest_hash = checkpoint_record_hash_v2(
        latest,
        expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    if latest["sequence"] != sequence or latest_hash != record_hash:
        raise V2CheckpointProviderError(
            "Authenticated checkpoint history does not match the independent external head pin"
        )
    return {
        "external_head_pin_matched": True,
        "history_complete_from_bootstrap": True,
        "history_record_count": len(records),
        "sequence": latest["sequence"],
        "height": latest["height"],
        "record_hash": latest_hash,
        "pin_provenance_independently_authenticated": False,
        "rollback_resistant": False,
        "finalized": False,
    }
