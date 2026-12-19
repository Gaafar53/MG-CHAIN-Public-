import unittest

from mg_chain_block import (
    BLOCK_DOMAIN, BlockValidationError, _block_hash_fields,
    transaction_id, validate_block_envelope,
)


class BlockEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.parent = "a" * 64
        self.block = {
            "network": "MG-CHAIN",
            "chain_id": 7737005,
            "height": 2,
            "parent_hash": self.parent,
            "proposer_id": "mgp1-" + ("1" * 64),
            "transactions": [],
        }
        self.block["block_hash"] = _block_hash_fields(self.block)

    def test_valid_empty_block_envelope(self):
        result = validate_block_envelope(
            self.block, expected_height=2, expected_parent_hash=self.parent
        )
        self.assertTrue(result["valid"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["state_transition_executed"])

    def test_transaction_id_is_deterministic(self):
        payload = {"amount": 12, "recipient": "mg1-example"}
        self.assertEqual(
            transaction_id("transfer", payload),
            transaction_id("transfer", {"recipient": "mg1-example", "amount": 12}),
        )

    def test_valid_transaction_in_block(self):
        payload = {"amount": 12, "recipient": "mg1-example"}
        tx = {
            "type": "transfer",
            "payload": payload,
            "tx_id": transaction_id("transfer", payload),
        }
        self.block["transactions"] = [tx]
        self.block["block_hash"] = _block_hash_fields(self.block)
        result = validate_block_envelope(
            self.block, expected_height=2, expected_parent_hash=self.parent
        )
        self.assertEqual(result["transaction_count"], 1)

    def test_wrong_parent_rejected(self):
        with self.assertRaisesRegex(BlockValidationError, "parent hash"):
            validate_block_envelope(
                self.block, expected_height=2, expected_parent_hash="b" * 64
            )

    def test_wrong_height_rejected(self):
        with self.assertRaisesRegex(BlockValidationError, "height"):
            validate_block_envelope(
                self.block, expected_height=3, expected_parent_hash=self.parent
            )

    def test_tampered_block_rejected(self):
        self.block["proposer_id"] = "mgp1-" + ("2" * 64)
        with self.assertRaisesRegex(BlockValidationError, "hash mismatch"):
            validate_block_envelope(
                self.block, expected_height=2, expected_parent_hash=self.parent
            )

    def test_duplicate_transaction_rejected(self):
        payload = {"amount": 3}
        tx = {
            "type": "transfer",
            "payload": payload,
            "tx_id": transaction_id("transfer", payload),
        }
        self.block["transactions"] = [tx, tx.copy()]
        self.block["block_hash"] = _block_hash_fields(self.block)
        with self.assertRaisesRegex(BlockValidationError, "Duplicate"):
            validate_block_envelope(
                self.block, expected_height=2, expected_parent_hash=self.parent
            )

    def test_v1_rejects_one_whole_mg_as_base_unit_integer(self):
        with self.assertRaisesRegex(BlockValidationError, "Transaction integer exceeds safe range"):
            transaction_id("transfer", {"amount": 10 ** 18})

    def test_floating_point_payload_rejected(self):
        with self.assertRaisesRegex(BlockValidationError, "Floating-point"):
            transaction_id("transfer", {"amount": 1.25})

    def test_malformed_transaction_id_rejected(self):
        tx = {"type": "transfer", "payload": {}, "tx_id": "0" * 64}
        self.block["transactions"] = [tx]
        self.block["block_hash"] = _block_hash_fields(self.block)
        with self.assertRaisesRegex(BlockValidationError, "ID mismatch"):
            validate_block_envelope(
                self.block, expected_height=2, expected_parent_hash=self.parent
            )


if __name__ == "__main__":
    unittest.main()
