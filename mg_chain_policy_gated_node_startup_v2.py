"""Fail-closed startup coordinator for the local V2 peer harness.

This coordinator is deliberately dependency-injected: a caller must provide
the complete policy-aware checkpoint recovery verifier and its trusted inputs.
It will not silently start the peer listener if verification is missing or
incomplete. It does not configure consensus or activate validators.
"""
import inspect


class V2PolicyGatedStartupError(RuntimeError):
    """Local peer listener was not started because recovery trust failed."""


async def start_policy_gated_local_peer(runtime, host, port, recovery_verifier):
    """Verify policy-aware recovery before binding the local peer listener.

    recovery_verifier must be a zero-argument callable that executes
    verify_policy_aware_checkpointed_recovery_v2 with independently provisioned
    policy-head, key, governance, genesis, checkpoint-provider, and chain-store
    inputs. This module never obtains those trust inputs from the local node DB.
    """
    if runtime is None or not callable(getattr(runtime, "start", None)):
        raise V2PolicyGatedStartupError("A valid local peer runtime is required")
    if not callable(recovery_verifier):
        raise V2PolicyGatedStartupError(
            "Independent policy-aware recovery verifier is required; listener not started"
        )
    try:
        result = recovery_verifier()
        if inspect.isawaitable(result):
            result = await result
    except Exception as error:
        raise V2PolicyGatedStartupError(
            "Policy-aware recovery failed; local peer listener was not started"
        ) from error

    if not isinstance(result, dict):
        raise V2PolicyGatedStartupError(
            "Recovery verifier returned malformed evidence; listener not started"
        )
    if (result.get("policy_verified_before_recovery") is not True
            or result.get("governance_approvals_verified") is not True
            or result.get("recovery_gate_read_only") is not True
            or result.get("policy_activated") is not False
            or result.get("validator_set_activated") is not False
            or result.get("finalized") is not False
            or result.get("rollback_resistant") is not False
            or not isinstance(result.get("checkpoint_recovery"), dict)
            or result["checkpoint_recovery"].get("ok") is not True
            or result["checkpoint_recovery"].get("trusted") is not True
            or result["checkpoint_recovery"].get("external_checkpoint_authenticated") is not True
            or result["checkpoint_recovery"].get("finalized") is not False):
        raise V2PolicyGatedStartupError(
            "Recovery evidence does not satisfy the local startup contract"
        )

    try:
        address = await runtime.start(host, port)
    except Exception as error:
        raise V2PolicyGatedStartupError(
            "Verified local runtime could not bind; startup aborted"
        ) from error

    return {
        "started": True,
        "address": address,
        "policy_sequence": result.get("policy_sequence"),
        "policy_record_hash": result.get("policy_record_hash"),
        "policy_verified_before_bind": True,
        "validator_set_activated": False,
        "finalized": False,
        "public_network": False,
    }
