import tempfile
import unittest
from unittest.mock import patch

from mg_chain_checkpoint_governed_policy_sqlite_store_v2 import (
    V2SQLiteGovernedPolicyStore,
)
from mg_chain_policy_aware_recovery_gate_v2 import (
    V2PolicyAwareRecoveryGateError,
    verify_policy_aware_checkpointed_recovery_v2,
)
from test_mg_chain_checkpoint_governed_policy_history_v2 import (
    GovernedPolicyHistoryTests,
)


class PolicyRecoverySQLiteIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = GovernedPolicyHistoryTests()
        self.fixture.setUp()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = self.fixture._new_sqlite_policy_store(self.temp.name)
        history, head, approvals = self.fixture.valid()
        initialized = self.store.initialize(
            history,
            self.fixture.policy,
            head,
            approvals,
            self.fixture.authority_keys,
            self.fixture.governance_keys,
            self.fixture.governance_policy,
        )
        self.assertEqual(initialized["status"], "INITIALIZED")
        self.head = head
        self.kwargs = {
            "trusted_policy_head": head,
            "trusted_policy_authority_public_keys": self.fixture.authority_keys,
            "pinned_governance_public_keys": self.fixture.governance_keys,
            "governance_policy": self.fixture.governance_policy,
            "trusted_genesis_manifest": {"genesis": "trusted-fixture"},
            "expected_genesis_hash": self.fixture.genesis_hash,
            "expected_chain_id": self.fixture.chain_id,
            "trusted_validator_public_keys": {"validator": b"pinned-key"},
        }

    def _gate(self, store=None, **overrides):
        args = dict(self.kwargs)
        args.update(overrides)
        return verify_policy_aware_checkpointed_recovery_v2(
            object(), object(), self.store if store is None else store, **args
        )

    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_checkpointed_recovery_v2")
    def test_real_sqlite_and_crypto_policy_verification_precede_chain_recovery(self, recover):
        recover.return_value = {
            "ok": True,
            "trusted": True,
            "external_checkpoint_authenticated": True,
            "height": 0,
            "finalized": False,
            "rollback_resistant": False,
        }
        # Reopen the actual on-disk store; no mocked policy verifier is used.
        reopened = V2SQLiteGovernedPolicyStore(
            self.temp.name + "/governed-policy.db",
            expected_chain_id=self.fixture.chain_id,
            expected_genesis_hash=self.fixture.genesis_hash,
        )
        result = self._gate(store=reopened)
        self.assertTrue(result["policy_verified_before_recovery"])
        self.assertTrue(result["governance_approvals_verified"])
        self.assertEqual(result["policy_sequence"], self.head["policy_sequence"])
        self.assertEqual(result["checkpoint_recovery"]["external_checkpoint_authenticated"], True)
        recover.assert_called_once()

    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_checkpointed_recovery_v2")
    def test_wrong_independent_policy_head_stops_before_chain_recovery(self, recover):
        wrong_head = dict(self.head, record_hash="f" * 64)
        with self.assertRaisesRegex(
            V2PolicyAwareRecoveryGateError, "does not match independent trusted pin"
        ):
            self._gate(trusted_policy_head=wrong_head)
        recover.assert_not_called()

    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_checkpointed_recovery_v2")
    def test_modified_policy_snapshot_fails_real_history_verification(self, recover):
        class AlteredSnapshot:
            def read_state(inner_self):
                state = self.store.read_state()
                state["current_policy"] = {"schema_version": 1, "keys": []}
                return state

        with self.assertRaisesRegex(
            V2PolicyAwareRecoveryGateError, "verification failed; recovery was not attempted"
        ):
            self._gate(store=AlteredSnapshot())
        recover.assert_not_called()

    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_checkpointed_recovery_v2")
    def test_malformed_store_snapshot_fails_closed(self, recover):
        class MalformedStore:
            def read_state(inner_self):
                return None

        with self.assertRaisesRegex(
            V2PolicyAwareRecoveryGateError, "malformed state"
        ):
            self._gate(store=MalformedStore())
        recover.assert_not_called()

    @patch("mg_chain_policy_aware_recovery_gate_v2.verify_checkpointed_recovery_v2")
    def test_checkpoint_recovery_failure_is_not_reported_as_success(self, recover):
        recover.side_effect = ValueError("checkpoint not authenticated")
        with self.assertRaisesRegex(
            V2PolicyAwareRecoveryGateError, "recovery failed after policy verification"
        ):
            self._gate()
        recover.assert_called_once()


if __name__ == "__main__":
    unittest.main()
