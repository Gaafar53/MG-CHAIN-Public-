"""Policy-aware, read-only gate for local V2 recovery.

The gate verifies the locally persisted governed witness-policy history against
an independently supplied policy-head pin before invoking the existing
authenticated checkpoint recovery gate. It does not activate validators or
policies and does not change consensus behavior.
"""
from mg_chain_checkpoint_governed_policy_history_v2 import (
    V2GovernedPolicyHistoryError,
    verify_governed_witness_policy_history_v2,
)
from mg_chain_checkpoint_recovery_gate_v2 import (
    verify_checkpointed_recovery_v2,
)


class V2PolicyAwareRecoveryGateError(ValueError):
    """Governed policy or authenticated checkpoint recovery was not accepted."""


def verify_policy_aware_checkpointed_recovery_v2(
    checkpoint_provider,
    chain_store,
    policy_store,
    *,
    trusted_policy_head,
    trusted_policy_authority_public_keys,
    pinned_governance_public_keys,
    governance_policy,
    trusted_genesis_manifest,
    expected_genesis_hash,
    expected_chain_id,
    trusted_validator_public_keys,
):
    """Verify policy trust first, then chain recovery; perform no writes.

    trusted_policy_head must come from a separately authenticated trust domain,
    not from policy_store.read_state(). The local SQLite head is compared to
    this pin and the complete policy history and approvals are re-verified.
    """
    if policy_store is None:
        raise V2PolicyAwareRecoveryGateError(
            "Governed witness-policy store is required"
        )
    try:
        state = policy_store.read_state()
        if not isinstance(state, dict):
            raise V2PolicyAwareRecoveryGateError(
                "Governed witness-policy store returned malformed state"
            )
        if state.get("trusted_policy_head") != trusted_policy_head:
            raise V2PolicyAwareRecoveryGateError(
                "Local governed policy head does not match independent trusted pin"
            )
        policy_result = verify_governed_witness_policy_history_v2(
            state["signed_history"],
            trusted_policy_authority_public_keys,
            state["current_policy"],
            trusted_policy_head,
            state["governance_approvals_by_sequence"],
            pinned_governance_public_keys,
            governance_policy,
            expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
    except V2PolicyAwareRecoveryGateError:
        raise
    except (V2GovernedPolicyHistoryError, KeyError, TypeError, ValueError) as error:
        raise V2PolicyAwareRecoveryGateError(
            "Governed witness-policy verification failed; recovery was not attempted"
        ) from error

    try:
        recovery = verify_checkpointed_recovery_v2(
            checkpoint_provider,
            chain_store,
            trusted_genesis_manifest=trusted_genesis_manifest,
            expected_genesis_hash=expected_genesis_hash,
            expected_chain_id=expected_chain_id,
            trusted_validator_public_keys=trusted_validator_public_keys,
        )
    except Exception as error:
        raise V2PolicyAwareRecoveryGateError(
            "Authenticated checkpoint recovery failed after policy verification"
        ) from error

    return {
        "policy_verified_before_recovery": True,
        "policy_sequence": policy_result["policy_sequence"],
        "policy_record_hash": policy_result["record_hash"],
        "governance_approvals_verified": True,
        "checkpoint_recovery": recovery,
        "policy_activated": False,
        "validator_set_activated": False,
        "recovery_gate_read_only": True,
        "rollback_resistant": False,
        "finalized": False,
    }
