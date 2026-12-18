import copy
import unittest

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_block import _block_hash_fields
from mg_chain_certificate import sign_vote, validator_id
from mg_chain_sync import BlockSyncError, validate_block_batch


class BlockSyncTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.validators = {
            validator_id(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.proposer = next(iter(self.validators))
        self.parent = "a" * 64
        self.state = {
            "accounts": {
                "mg1-alice": {"balance": 1000, "nonce": 0},
                "mg1-bob": {"balance": 250, "nonce": 0},
            },
            "total_supply": 1250,
        }

    def make_entry(self, height, parent, round_number=0):
        block = {
            "network": "MG-CHAIN",
            "chain_id": 7737005,
            "height": height,
            "parent_hash": parent,
            "proposer_id": self.proposer,
            "transactions": [],
        }
        block["block_hash"] = _block_hash_fields(block)
        votes = [
            sign_vote(
                key, height=height, round_number=round_number,
                block_hash=block["block_hash"], parent_hash=parent,
            )
            for key in self.keys[:3]
        ]
        return {"block": block, "votes": votes, "round": round_number}

    def test_two_contiguous_blocks_are_verified_and_staged(self):
        first = self.make_entry(2, self.parent)
        second = self.make_entry(3, first["block"]["block_hash"])
        result = validate_block_batch(
            [first, second], self.validators, self.state,
            start_height=2, start_parent_hash=self.parent,
        )
        self.assertTrue(result["valid"])
        self.assertEqual((result["start_height"], result["end_height"]), (2, 3))
        self.assertEqual(result["blocks_verified"], 2)
        self.assertEqual(result["last_block_hash"], second["block"]["block_hash"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["persisted"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_rejects_gap_or_wrong_parent_link(self):
        first = self.make_entry(2, self.parent)
        second = self.make_entry(4, first["block"]["block_hash"])
        with self.assertRaises(BlockSyncError):
            validate_block_batch(
                [first, second], self.validators, self.state,
                start_height=2, start_parent_hash=self.parent,
            )

    def test_rejects_bad_quorum(self):
        entry = self.make_entry(2, self.parent)
        entry["votes"] = entry["votes"][:2]
        with self.assertRaises(BlockSyncError):
            validate_block_batch(
                [entry], self.validators, self.state,
                start_height=2, start_parent_hash=self.parent,
            )

    def test_rejects_malformed_entry_and_oversized_batch(self):
        with self.assertRaises(BlockSyncError):
            validate_block_batch(
                [{"block": {}, "votes": [], "round": 0, "extra": 1}],
                self.validators, self.state,
                start_height=2, start_parent_hash=self.parent,
            )
        with self.assertRaises(BlockSyncError):
            validate_block_batch(
                [{"block": {}, "votes": [], "round": 0}] * 33,
                self.validators, self.state,
                start_height=2, start_parent_hash=self.parent,
            )

    def test_input_parent_state_is_not_mutated(self):
        original = copy.deepcopy(self.state)
        entry = self.make_entry(2, self.parent)
        validate_block_batch(
            [entry], self.validators, self.state,
            start_height=2, start_parent_hash=self.parent,
        )
        self.assertEqual(self.state, original)


if __name__ == "__main__":
    unittest.main()
