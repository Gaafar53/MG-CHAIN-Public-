"""Strict policy-aware recovery gate requiring an external checkpoint head pin.

This wrapper verifies the provider's full signed history against a caller-
supplied independently retained checkpoint head pin, then verifies governed
policy state, and only then performs V2 chain recovery.
"""
from mg_chain_external_checkpoint_head_pin_v2 import (
    verify_checkpoint_history_against_external_head_pin_v2,
)
from mg_chain_policy_aware_recovery_gate_v2 import (
    V2PolicyAwareRecoveryGateError,
    verify_policy_aware_checkpointed_recovery_v2,
)


def verify_fully_pinned_policy_aware_checkpointed_recovery_v2(
    checkpoint_provider,
    chain_store,
    policy_store,
    *,
    trusted_checkpoint_head_pin,
    **policy_gate_kwargs,
):
    """Verify checkpoint pin, governed policy, then chain replay; perform no writes.

    The checkpoint head pin and policy head pin must both be supplied from
    independently retained trust sources. The checkpoint pin verifier does not
    authenticate or persist either pin.
    """
    expected_chain_id = policy_gate_kwargs.get("expected_chain_id")
    expected_genesis_hash = policy_gate_kwargs.get("expected_genesis_hash")
    try:
        checkpoint_pin_result = (
            verify_checkpoint_history_against_external_head_pin_v2(
                checkpoint_provider,
                trusted_checkpoint_head_pin,
                expected_chain_id=expected_chain_id,
                expected_genesis_hash=expected_genesis_hash,
            )
        )
    except Exception as error:
        raise V2PolicyAwareRecoveryGateError(
            "External checkpoint head pin verification failed; chain recovery was not attempted"
        ) from error

    policy_result = verify_policy_aware_checkpointed_recovery_v2(
        checkpoint_provider,
        chain_store,
        policy_store,
        **policy_gate_kwargs,
    )
    return {
        **policy_result,
        "checkpoint_head_pin_verified_before_recovery": True,
        "checkpoint_head_pin": checkpoint_pin_result,
        "rollback_resistant": False,
        "finalized": False,
    }
