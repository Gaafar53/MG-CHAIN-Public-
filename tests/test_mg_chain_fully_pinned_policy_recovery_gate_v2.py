"""Integration tests for the fully pinned policy-aware recovery gate.

The end-to-end fixtures live in test_mg_chain_full_policy_checkpoint_recovery_v2.
This module imports that suite so the two strict-gate scenarios are discoverable
as a focused test target without duplicating cryptographic fixture construction.
"""
from test_mg_chain_full_policy_checkpoint_recovery_v2 import (
    FullPolicyCheckpointRecoveryIntegrationTests,
)


class FullyPinnedPolicyRecoveryGateTests(FullPolicyCheckpointRecoveryIntegrationTests):
    def test_fully_pinned_gate_checks_both_external_pins_before_chain_recovery(self):
        super().test_fully_pinned_gate_checks_both_external_pins_before_chain_recovery()

    def test_fully_pinned_gate_rejects_restored_provider_before_chain_recovery(self):
        super().test_fully_pinned_gate_rejects_restored_provider_before_chain_recovery()
