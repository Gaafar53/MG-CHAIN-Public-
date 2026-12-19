import unittest

from mg_chain_witness_recovery_adapter_v2 import (
    V2WitnessRecoveryAdapterError,
    trusted_recovery_tip_from_witness_quorum_v2,
)


class V2WitnessRecoveryAdapterTests(unittest.TestCase):
    def setUp(self):
        self.pin = {
            "chain_id": 7737005,
            "genesis_hash": "a" * 64,
            "sequence": 12,
            "record_hash": "b" * 64,
        }
        self.result = {
            **self.pin,
            "quorum_verified": True,
            "signature_count": 3,
            "required_quorum": 3,
            "witness_count": 4,
            "witness_state_independence_established": False,
            "rollback_resistant": False,
            "finalized": False,
        }

    def test_verified_quorum_maps_to_trusted_recovery_tip(self):
        self.assertEqual(
            trusted_recovery_tip_from_witness_quorum_v2(
                self.pin, self.result,
            ),
            {"height": 12, "block_hash": "b" * 64},
        )

    def test_unverified_quorum_is_rejected(self):
        result = dict(self.result, quorum_verified=False)
        with self.assertRaisesRegex(
                V2WitnessRecoveryAdapterError, "has not been verified"):
            trusted_recovery_tip_from_witness_quorum_v2(self.pin, result)

    def test_pin_mismatch_is_rejected(self):
        result = dict(self.result, record_hash="c" * 64)
        with self.assertRaisesRegex(
                V2WitnessRecoveryAdapterError, "does not match"):
            trusted_recovery_tip_from_witness_quorum_v2(self.pin, result)

    def test_two_of_four_is_rejected(self):
        result = dict(self.result, signature_count=2)
        with self.assertRaisesRegex(
                V2WitnessRecoveryAdapterError, "parameters are invalid"):
            trusted_recovery_tip_from_witness_quorum_v2(self.pin, result)

    def test_unsupported_security_claim_is_rejected(self):
        result = dict(self.result, rollback_resistant=True)
        with self.assertRaisesRegex(
                V2WitnessRecoveryAdapterError, "unsupported security guarantees"):
            trusted_recovery_tip_from_witness_quorum_v2(self.pin, result)

    def test_malformed_pin_is_rejected(self):
        pin = dict(self.pin, sequence=True)
        with self.assertRaisesRegex(
                V2WitnessRecoveryAdapterError, "values are invalid"):
            trusted_recovery_tip_from_witness_quorum_v2(pin, self.result)


if __name__ == "__main__":
    unittest.main()
