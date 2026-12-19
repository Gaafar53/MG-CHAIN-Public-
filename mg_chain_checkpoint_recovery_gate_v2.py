"""Fail-closed bridge from authenticated checkpoints to V2 recovery.

This module does not create consensus finality. It requires a provider whose
read method authenticates the current checkpoint and then asks the existing
read-only recovery verifier to replay the local database against that anchor.
"""
from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError
from mg_chain_checkpoint_record_v2 import (
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
)
from mg_chain_trusted_recovery_v2 import verify_trusted_recovery_v2


def verify_checkpointed_recovery_v2(
    provider, store, *, trusted_genesis_manifest, expected_genesis_hash,
    expected_chain_id, trusted_validator_public_keys,
):
    """Verify local history against a currently authenticated external checkpoint.

    The provider must implement the authenticated provider protocol. In
    production, use V2AuthenticatedCheckpointProviderAdapter backed by a
    separately administered service. An uninitialized provider is not a
    trusted state and is rejected. The local recovery verifier remains
    read-only; a valid local suffix beyond the checkpoint is reported as
    pending external append, not as externally anchored.
    """
    if provider is None:
        raise V2CheckpointProviderError(
            "Authenticated external checkpoint provider is required"
        )

    try:
        current_raw = provider.read_current_authenticated()
    except V2CheckpointProviderError:
        raise
    except Exception as error:
        raise V2CheckpointProviderError(
            "Could not authenticate/read checkpoint for recovery"
        ) from error

    if current_raw is None:
        raise V2CheckpointProviderError(
            "External checkpoint is not bootstrapped; recovery remains untrusted"
        )

    checkpoint = parse_checkpoint_record_json_v2(
        current_raw, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    expected_tip = {
        "height": checkpoint["height"],
        "block_hash": checkpoint["block_hash"],
    }

    result = verify_trusted_recovery_v2(
        store,
        trusted_genesis_manifest=trusted_genesis_manifest,
        expected_genesis_hash=expected_genesis_hash,
        trusted_validator_public_keys=trusted_validator_public_keys,
        expected_tip=expected_tip,
    )

    result = dict(result)
    result.update({
        "external_checkpoint_authenticated": True,
        "external_checkpoint_sequence": checkpoint["sequence"],
        "external_checkpoint_record_hash": checkpoint_record_hash_v2(
            checkpoint, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        ),
        "external_checkpoint_height": checkpoint["height"],
        "external_checkpoint_block_hash": checkpoint["block_hash"],
        "local_tip_externally_checkpointed": (
            result["height"] == checkpoint["height"]
        ),
        "finalized": False,
    })
    return result
