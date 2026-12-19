import unittest
from unittest.mock import patch

from mg_chain_policy_aware_recovery_gate_v2 import (
    V2PolicyAwareRecoveryGateError,
    verify_policy_aware_checkpointed_recovery_v2,
)


class FakePolicyStore:
    def __init__(self, head=None):
        self.head = head or {"policy_sequence": 0, "record_hash": "a" * 64}

    def read_state(self):
        return {
            "trusted_policy_head": self.head,
            "signed_history": [b"bootstrap-envelope"],
            "current_policy": {"validators": []},
            "governance_approvals_by_sequence": {},
        }


class PolicyAwareRecoveryGateTests(unittest.TestCase):
    def setUp(self):
        self.head = {"policy_sequence": 0, "record_hash": "a" * 64}
        self.kwargs = dict(
            trusted_policy_head=self.head,
            trusted_policy_authority_public_keys={"policy-authority": b"key"},
            pinned_governance_public_keys={"governance": b"key"},
            governance_policy={"threshold": 2},
            trusted_genesis_manifest={"genesis": True},
            expected_genesis_hash="b" * 64,
            expected_chain_id=7737005,
            trusted_validator_public_keys={"validator": b"key"},
        )

    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_checkpointed_recovery_v2")
    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_governed_witness_policy_history_v2")
    def test_policy_is_verified_before_read_only_chain_recovery(self, verify_policy, verify_chain):
        verify_policy.return_value = {
            "policy_sequence": 0, "record_hash": "a" * 64,
        }
        verify_chain.return_value = {"trusted": True, "finalized": False}
        result = verify_policy_aware_checkpointed_recovery_v2(
            object(), object(), FakePolicyStore(), **self.kwargs
        )
        verify_policy.assert_called_once()
        verify_chain.assert_called_once()
        self.assertTrue(result["policy_verified_before_recovery"])
        self.assertTrue(result["governance_approvals_verified"])
        self.assertFalse(result["policy_activated"])
        self.assertFalse(result["validator_set_activated"])
        self.assertFalse(result["finalized"])

    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_checkpointed_recovery_v2")
    def test_mismatched_independent_policy_head_stops_before_chain_recovery(self, verify_chain):
        wrong = dict(self.head, record_hash="c" * 64)
        with self.assertRaisesRegex(V2PolicyAwareRecoveryGateError, "independent trusted pin"):
            verify_policy_aware_checkpointed_recovery_v2(
                object(), object(), FakePolicyStore(wrong), **self.kwargs
            )
        verify_chain.assert_not_called()

    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_checkpointed_recovery_v2")
    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_governed_witness_policy_history_v2")
    def test_invalid_policy_history_stops_before_chain_recovery(self, verify_policy, verify_chain):
        verify_policy.side_effect = ValueError("invalid approvals")
        with self.assertRaisesRegex(V2PolicyAwareRecoveryGateError, "verification failed"):
            verify_policy_aware_checkpointed_recovery_v2(
                object(), object(), FakePolicyStore(), **self.kwargs
            )
        verify_chain.assert_not_called()

    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_checkpointed_recovery_v2")
    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_governed_witness_policy_history_v2")
    def test_missing_policy_store_fails_closed(self, verify_policy, verify_chain):
        with self.assertRaisesRegex(V2PolicyAwareRecoveryGateError, "store is required"):
            verify_policy_aware_checkpointed_recovery_v2(
                object(), object(), None, **self.kwargs
            )
        verify_policy.assert_not_called()
        verify_chain.assert_not_called()


if __name__ == "__main__":
    unittest.main()
