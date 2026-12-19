"""Fail-closed acceptance of V2 witness-policy history with governance approvals.

Bootstrap policy sequence zero remains an out-of-band trust decision. Every
successor record must carry a threshold approval bundle bound to that exact
record hash and predecessor hash.
"""
import json

from mg_chain_checkpoint_witness_policy_history_v2 import (
    V2WitnessPolicyHistoryError,
    verify_witness_policy_history_v2,
)
from mg_chain_checkpoint_policy_governance_v2 import (
    V2PolicyGovernanceError,
    verify_witness_policy_change_approvals_v2,
)


class V2GovernedPolicyHistoryError(ValueError):
    """Signed policy history or its required governance approvals are invalid."""


def _decode_verified_record(raw):
    # The signed-history verifier has already enforced canonical JSON and
    # signatures. Parsing here is only to pass the exact verified record on.
    encoded = raw.encode("utf-8") if isinstance(raw, str) else raw
    envelope = json.loads(encoded.decode("utf-8"))
    return envelope["record"]


def verify_governed_witness_policy_history_v2(
    signed_history,
    trusted_policy_authority_public_keys,
    current_policy,
    trusted_policy_head,
    governance_approvals_by_sequence,
    pinned_governance_public_keys,
    governance_policy,
    *,
    expected_chain_id,
    expected_genesis_hash,
):
    """Verify signed history and threshold governance for every successor.

    governance_approvals_by_sequence must be a dict keyed by integer policy
    sequence. Its keys must be exactly 1..N-1 for an N-record history. The
    bootstrap record (sequence zero) is intentionally approved out-of-band.
    """
    try:
        history_result = verify_witness_policy_history_v2(
            signed_history,
            trusted_policy_authority_public_keys,
            current_policy,
            expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
            trusted_policy_head=trusted_policy_head,
        )
        if not isinstance(governance_approvals_by_sequence, dict):
            raise V2GovernedPolicyHistoryError(
                "Governance approvals must be keyed by integer policy sequence"
            )
        expected_sequences = set(range(1, len(signed_history)))
        supplied_sequences = set(governance_approvals_by_sequence)
        if any(type(sequence) is not int or sequence < 1 for sequence in supplied_sequences):
            raise V2GovernedPolicyHistoryError(
                "Governance approval sequence keys must be positive integers"
            )
        if supplied_sequences != expected_sequences:
            raise V2GovernedPolicyHistoryError(
                "Governance approval sequence keys must exactly cover every successor record"
            )

        approval_results = []
        for sequence in range(1, len(signed_history)):
            record = _decode_verified_record(signed_history[sequence])
            if record.get("policy_sequence") != sequence:
                raise V2GovernedPolicyHistoryError(
                    "Verified policy history sequence changed during acceptance"
                )
            try:
                result = verify_witness_policy_change_approvals_v2(
                    record,
                    governance_approvals_by_sequence[sequence],
                    pinned_governance_public_keys,
                    governance_policy,
                    expected_chain_id=expected_chain_id,
                    expected_genesis_hash=expected_genesis_hash,
                )
            except V2PolicyGovernanceError as error:
                raise V2GovernedPolicyHistoryError(
                    f"Governance approval verification failed at policy sequence {sequence}"
                ) from error
            approval_results.append(result)

        return {
            **history_result,
            "governance_approvals_verified": True,
            "governance_approval_results": approval_results,
            "bootstrap_policy_approval": "OUT_OF_BAND_TRUST_REQUIRED",
            "governance_policy_independently_authenticated": False,
            "approver_operator_independence_established": False,
            "rollback_resistant": False,
            "finalized": False,
        }
    except V2WitnessPolicyHistoryError as error:
        raise V2GovernedPolicyHistoryError(
            "Signed witness-policy history verification failed"
        ) from error
