"""Acceptance gate for one governed V2 witness-policy successor.

This module validates a proposed update before a caller persists or activates it.
It deliberately performs no storage writes and cannot make persistence atomic.
"""
import json

from mg_chain_checkpoint_governed_policy_history_v2 import (
    V2GovernedPolicyHistoryError,
    verify_governed_witness_policy_history_v2,
)
from mg_chain_checkpoint_witness_policy_history_v2 import (
    witness_policy_history_record_hash_v2,
)


class V2GovernedPolicyUpdateError(ValueError):
    """A proposed witness-policy update is not authorized or well-formed."""


def _decode_candidate_record(raw):
    if not isinstance(raw, (bytes, str)):
        raise V2GovernedPolicyUpdateError(
            "Candidate policy envelope must be bytes or text"
        )
    try:
        encoded = raw.encode("utf-8") if isinstance(raw, str) else raw

        def no_duplicates(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise V2GovernedPolicyUpdateError(
                        "Candidate policy envelope contains duplicate fields"
                    )
                result[key] = value
            return result

        envelope = json.loads(
            encoded.decode("utf-8"), object_pairs_hook=no_duplicates,
        )
    except V2GovernedPolicyUpdateError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as error:
        raise V2GovernedPolicyUpdateError(
            "Candidate policy envelope is malformed"
        ) from error
    if not isinstance(envelope, dict) or not isinstance(envelope.get("record"), dict):
        raise V2GovernedPolicyUpdateError(
            "Candidate policy envelope does not contain a record"
        )
    return envelope["record"]


def validate_governed_witness_policy_update_v2(
    trusted_signed_history,
    trusted_policy_head,
    current_policy,
    candidate_signed_envelope,
    proposed_policy,
    prior_governance_approvals_by_sequence,
    candidate_governance_approvals,
    trusted_policy_authority_public_keys,
    pinned_governance_public_keys,
    governance_policy,
    *,
    expected_chain_id,
    expected_genesis_hash,
):
    """Validate exactly one successor update before persistence/activation.

    The prior history and approvals are verified against the prior externally
    supplied head first. The candidate must extend that exact head by one
    sequence. The combined history is then verified again against the proposed
    policy and candidate approval bundle. No storage or activation is performed.
    """
    try:
        prior = verify_governed_witness_policy_history_v2(
            trusted_signed_history,
            trusted_policy_authority_public_keys,
            current_policy,
            trusted_policy_head,
            prior_governance_approvals_by_sequence,
            pinned_governance_public_keys,
            governance_policy,
            expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
    except V2GovernedPolicyHistoryError as error:
        raise V2GovernedPolicyUpdateError(
            "Existing governed policy history is not trusted"
        ) from error

    candidate_record = _decode_candidate_record(candidate_signed_envelope)
    expected_sequence = prior["policy_sequence"] + 1
    if type(candidate_record.get("policy_sequence")) is not int or candidate_record[
        "policy_sequence"
    ] != expected_sequence:
        raise V2GovernedPolicyUpdateError(
            "Candidate must be exactly the next policy sequence"
        )
    if candidate_record.get("previous_policy_record_hash") != trusted_policy_head[
        "record_hash"
    ]:
        raise V2GovernedPolicyUpdateError(
            "Candidate does not extend the trusted current policy head"
        )

    candidate_hash = witness_policy_history_record_hash_v2(
        candidate_record,
        expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    if not isinstance(prior_governance_approvals_by_sequence, dict):
        raise V2GovernedPolicyUpdateError(
            "Prior governance approvals must be a sequence-keyed dictionary"
        )
    combined_approvals = dict(prior_governance_approvals_by_sequence)
    if expected_sequence in combined_approvals:
        raise V2GovernedPolicyUpdateError(
            "Candidate approval sequence already exists in prior history"
        )
    combined_approvals[expected_sequence] = candidate_governance_approvals
    combined_history = list(trusted_signed_history) + [candidate_signed_envelope]
    candidate_head = {
        "policy_sequence": expected_sequence,
        "record_hash": candidate_hash,
    }

    try:
        accepted = verify_governed_witness_policy_history_v2(
            combined_history,
            trusted_policy_authority_public_keys,
            proposed_policy,
            candidate_head,
            combined_approvals,
            pinned_governance_public_keys,
            governance_policy,
            expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
    except V2GovernedPolicyHistoryError as error:
        raise V2GovernedPolicyUpdateError(
            "Candidate policy update failed signed-history or governance approval verification"
        ) from error

    return {
        "update_authorized_for_persistence": True,
        "policy_sequence": accepted["policy_sequence"],
        "record_hash": accepted["record_hash"],
        "policy_hash": accepted["policy_hash"],
        "governance_approvals_verified": True,
        "history_verified": True,
        "persistence_required": True,
        "atomic_persistence_required": True,
        "activation_performed": False,
        "rollback_resistant": False,
        "finalized": False,
    }
