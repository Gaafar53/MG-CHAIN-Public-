import unittest
from mg_chain_checkpoint_record_v2 import checkpoint_record_hash_v2
from mg_chain_witness_recovery_adapter_v2 import (
    V2WitnessRecoveryAdapterError, trusted_recovery_tip_from_witness_quorum_v2,
)

CHAIN_ID = 7737005
GENESIS = "a" * 64

class V2WitnessRecoveryAdapterTests(unittest.TestCase):
    def setUp(self):
        self.record = {
            "schema_version": 1, "chain_id": CHAIN_ID, "genesis_hash": GENESIS,
            "height": 9, "block_hash": "c" * 64, "sequence": 12,
            "previous_record_hash": "d" * 64,
        }
        self.pin = {
            "chain_id": CHAIN_ID, "genesis_hash": GENESIS, "sequence": 12,
            "record_hash": checkpoint_record_hash_v2(
                self.record, expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS),
        }
        self.result = {
            **self.pin, "quorum_verified": True, "signature_count": 3,
            "required_quorum": 3, "witness_count": 4,
            "witness_state_independence_established": False,
            "rollback_resistant": False, "finalized": False,
        }

    def convert(self, pin=None, record=None, result=None):
        return trusted_recovery_tip_from_witness_quorum_v2(
            self.pin if pin is None else pin,
            self.record if record is None else record,
            self.result if result is None else result,
            expected_chain_id=CHAIN_ID, expected_genesis_hash=GENESIS)

    def test_uses_actual_record_height_and_block_hash(self):
        self.assertEqual(self.convert(), {"height": 9, "block_hash": "c" * 64})

    def test_unverified_quorum_rejected(self):
        with self.assertRaisesRegex(V2WitnessRecoveryAdapterError, "not been verified"):
            self.convert(result=dict(self.result, quorum_verified=False))

    def test_pin_mismatch_rejected(self):
        with self.assertRaisesRegex(V2WitnessRecoveryAdapterError, "does not match"):
            self.convert(result=dict(self.result, record_hash="e" * 64))

    def test_two_of_four_rejected(self):
        with self.assertRaisesRegex(V2WitnessRecoveryAdapterError, "parameters are invalid"):
            self.convert(result=dict(self.result, signature_count=2))

    def test_unsupported_claim_rejected(self):
        with self.assertRaisesRegex(V2WitnessRecoveryAdapterError, "unsupported"):
            self.convert(result=dict(self.result, rollback_resistant=True))

    def test_record_hash_mismatch_rejected(self):
        with self.assertRaisesRegex(V2WitnessRecoveryAdapterError, "does not match"):
            self.convert(record=dict(self.record, block_hash="f" * 64))

    def test_record_sequence_mismatch_rejected(self):
        with self.assertRaises(V2WitnessRecoveryAdapterError):
            self.convert(record=dict(self.record, sequence=11))

    def test_boolean_sequence_rejected(self):
        with self.assertRaisesRegex(V2WitnessRecoveryAdapterError, "values are invalid"):
            self.convert(pin=dict(self.pin, sequence=True))

if __name__ == "__main__":
    unittest.main()
