import unittest

from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError
from mg_chain_checkpoint_record_v2 import (
    canonical_checkpoint_record_bytes_v2,
    checkpoint_record_hash_v2,
)
from mg_chain_checkpoint_witness_consistency_v2 import (
    verify_checkpoint_witness_consistency_v2,
)


class FakeWitness:
    def __init__(self, raw=None, error=None):
        self.raw = raw
        self.error = error

    def read_current_authenticated(self):
        if self.error:
            raise self.error
        return self.raw


class V2CheckpointWitnessConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.record = {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "height": 0,
            "block_hash": None,
            "sequence": 0,
            "previous_record_hash": None,
        }
        self.raw = canonical_checkpoint_record_bytes_v2(
            self.record, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def verify(self, witnesses):
        return verify_checkpoint_witness_consistency_v2(
            self.raw, witnesses, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_two_witnesses_agree(self):
        result = self.verify([FakeWitness(self.raw), FakeWitness(self.raw)])
        self.assertTrue(result["witnesses_agree"])
        self.assertEqual(result["witness_count"], 2)
        self.assertFalse(result["independent_rollback_resistance_established"])
        self.assertFalse(result["finalized"])

    def test_fewer_than_two_witnesses_rejected(self):
        with self.assertRaises(V2CheckpointProviderError):
            self.verify([FakeWitness(self.raw)])

    def test_disagreeing_witness_rejected(self):
        different = dict(
            self.record, sequence=1, height=1, block_hash="b" * 64,
            previous_record_hash=checkpoint_record_hash_v2(
                self.record, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        )
        different_raw = canonical_checkpoint_record_bytes_v2(
            different, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        with self.assertRaisesRegex(V2CheckpointProviderError, "disagrees"):
            self.verify([FakeWitness(self.raw), FakeWitness(different_raw)])

    def test_uninitialized_witness_rejected(self):
        with self.assertRaisesRegex(V2CheckpointProviderError, "not bootstrapped"):
            self.verify([FakeWitness(self.raw), FakeWitness(None)])

    def test_unavailable_witness_rejected(self):
        with self.assertRaisesRegex(V2CheckpointProviderError, "read failed"):
            self.verify([
                FakeWitness(self.raw),
                FakeWitness(error=OSError("offline")),
            ])

    def test_missing_authenticated_read_rejected(self):
        with self.assertRaisesRegex(V2CheckpointProviderError, "lacks authenticated read"):
            self.verify([FakeWitness(self.raw), object()])

    def test_wrong_chain_identity_rejected(self):
        wrong = dict(self.record, chain_id=self.chain_id + 1)
        wrong_raw = canonical_checkpoint_record_bytes_v2(
            wrong, expected_chain_id=self.chain_id + 1,
            expected_genesis_hash=self.genesis_hash,
        )
        with self.assertRaises(V2CheckpointProviderError):
            with self.assertRaises(V2CheckpointProviderError):
            verify_checkpoint_witness_consistency_v2(
                wrong_raw, [FakeWitness(self.raw), FakeWitness(self.raw)],
                expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )


if __name__ == "__main__":
    unittest.main()
