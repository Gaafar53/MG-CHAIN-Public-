"""Bridge a verified V2 witness quorum pin to trusted recovery inputs.

The signed pin contains a checkpoint-record hash, not a block hash. This
adapter therefore requires the full canonical checkpoint record and verifies
its hash and sequence before extracting its actual height and block hash.
"""
import re

from mg_chain_checkpoint_record_v2 import (
    V2CheckpointRecordError,
    checkpoint_record_hash_v2,
    validate_checkpoint_record_v2,
)


class V2WitnessRecoveryAdapterError(ValueError):
    """Witness evidence cannot safely be used as a recovery checkpoint."""


_PIN_FIELDS = {"chain_id", "genesis_hash", "sequence", "record_hash"}
_HEX_32 = re.compile(r"[0-9a-f]{64}")


def trusted_recovery_tip_from_witness_quorum_v2(
    pin, checkpoint_record, quorum_result, *,
    expected_chain_id, expected_genesis_hash,
):
    """Return an expected_tip only for a matching verified 3-of-4 quorum."""
    if not isinstance(pin, dict) or set(pin) != _PIN_FIELDS:
        raise V2WitnessRecoveryAdapterError("Checkpoint pin schema is invalid")
    if (type(pin["chain_id"]) is not int
            or type(pin["sequence"]) is not int or pin["sequence"] < 0
            or not isinstance(pin["genesis_hash"], str)
            or not _HEX_32.fullmatch(pin["genesis_hash"])
            or not isinstance(pin["record_hash"], str)
            or not _HEX_32.fullmatch(pin["record_hash"])):
        raise V2WitnessRecoveryAdapterError("Checkpoint pin values are invalid")
    if (pin["chain_id"] != expected_chain_id
            or pin["genesis_hash"] != expected_genesis_hash):
        raise V2WitnessRecoveryAdapterError("Checkpoint pin trusted identity mismatch")
    if not isinstance(quorum_result, dict):
        raise V2WitnessRecoveryAdapterError("Verified witness quorum result is required")
    if quorum_result.get("quorum_verified") is not True:
        raise V2WitnessRecoveryAdapterError("Witness quorum has not been verified")
    expected = {
        "chain_id": pin["chain_id"],
        "genesis_hash": pin["genesis_hash"],
        "sequence": pin["sequence"],
        "record_hash": pin["record_hash"],
    }
    if any(quorum_result.get(key) != value for key, value in expected.items()):
        raise V2WitnessRecoveryAdapterError(
            "Witness quorum result does not match the checkpoint pin"
        )
    if (quorum_result.get("required_quorum") != 3
            or quorum_result.get("witness_count") != 4
            or type(quorum_result.get("signature_count")) is not int
            or not 3 <= quorum_result["signature_count"] <= 4):
        raise V2WitnessRecoveryAdapterError("Witness quorum parameters are invalid")
    if (quorum_result.get("witness_state_independence_established") is not False
            or quorum_result.get("rollback_resistant") is not False
            or quorum_result.get("finalized") is not False):
        raise V2WitnessRecoveryAdapterError(
            "Witness result claims unsupported security guarantees"
        )
    try:
        record = validate_checkpoint_record_v2(
            checkpoint_record, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
        calculated_hash = checkpoint_record_hash_v2(
            record, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
    except V2CheckpointRecordError as error:
        raise V2WitnessRecoveryAdapterError(
            "Checkpoint record failed validation"
        ) from error
    if (record["sequence"] != pin["sequence"]
            or calculated_hash != pin["record_hash"]):
        raise V2WitnessRecoveryAdapterError(
            "Checkpoint record does not match the quorum-pinned record hash"
        )
    return {
        "height": record["height"],
        "block_hash": record["block_hash"],
    }
