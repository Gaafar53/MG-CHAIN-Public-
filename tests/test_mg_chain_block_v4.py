import copy
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_signed_transaction_v4 import build_signed_transfer_v4, derive_address_v4
from mg_chain_block_v4 import (
    V4BlockError, build_block_v4, execute_block_v4, validate_block_v4,
)


class V4BlockTests(unittest.TestCase):
    def setUp(self):
        self.alice_key = SigningKey.from_secret_exponent(61, curve=NIST256p)
        self.bob_key = SigningKey.from_secret_exponent(67, curve=NIST256p)
        self.alice = derive_address_v4(self.alice_key.get_verifying_key().to_der())
        self.bob = derive_address_v4(self.bob_key.get_verifying_key().to_der())
        self.state = {
            "network": "MG-CHAIN", "chain_id": 7737005,
            "protocol_version": 4, "total_supply": "1000",
            "accounts": {
                self.alice: {"balance": "800", "nonce": "0"},
                self.bob: {"balance": "200", "nonce": "0"},
            },
        }
        self.parent_hash = "a" * 64
        self.proposer = "mgp1-" + "b" * 64

    def transaction(self):
        return build_signed_transfer_v4(
            self.alice_key, recipient=self.bob, amount="100", nonce="1"
        )

    def test_build_validate_and_execute_signed_block(self):
        block = build_block_v4(
            height=1, parent_hash=self.parent_hash, proposer_id=self.proposer,
            transactions=[self.transaction()],
        )
        envelope = validate_block_v4(
            block, expected_height=1, expected_parent_hash=self.parent_hash
        )
        result = execute_block_v4(
            block, self.state, expected_height=1,
            expected_parent_hash=self.parent_hash,
        )
        self.assertEqual(envelope["block_hash"], block["block_hash"])
        self.assertEqual(result["state"]["accounts"][self.alice]["balance"], "700")
        self.assertEqual(result["state"]["accounts"][self.bob]["balance"], "300")
        self.assertTrue(result["supply_conserved"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])

    def test_unsigned_or_tampered_transaction_cannot_enter_block(self):
        tx = self.transaction()
        tx.pop("signature")
        with self.assertRaisesRegex(V4BlockError, "Invalid signed transaction"):
            build_block_v4(
                height=1, parent_hash=self.parent_hash,
                proposer_id=self.proposer, transactions=[tx],
            )

    def test_block_hash_covers_transaction_signature(self):
        block = build_block_v4(
            height=1, parent_hash=self.parent_hash, proposer_id=self.proposer,
            transactions=[self.transaction()],
        )
        altered = copy.deepcopy(block)
        altered["transactions"][0]["payload"]["amount"] = "101"
        with self.assertRaises(V4BlockError):
            validate_block_v4(
                altered, expected_height=1,
                expected_parent_hash=self.parent_hash,
            )

    def test_wrong_parent_height_and_version_are_rejected(self):
        block = build_block_v4(
            height=1, parent_hash=self.parent_hash, proposer_id=self.proposer,
            transactions=[],
        )
        with self.assertRaisesRegex(V4BlockError, "height"):
            validate_block_v4(block, expected_height=2,
                              expected_parent_hash=self.parent_hash)
        with self.assertRaisesRegex(V4BlockError, "parent"):
            validate_block_v4(block, expected_height=1,
                              expected_parent_hash="c" * 64)
        altered = dict(block, protocol_version=3)
        with self.assertRaisesRegex(V4BlockError, "protocol"):
            validate_block_v4(altered, expected_height=1,
                              expected_parent_hash=self.parent_hash)

    def test_duplicate_transaction_intent_is_rejected(self):
        block = {
            "network": "MG-CHAIN", "chain_id": 7737005,
            "protocol_version": 4, "height": 1,
            "parent_hash": self.parent_hash, "proposer_id": self.proposer,
            "transactions": [self.transaction(), self.transaction()],
        }
        with self.assertRaisesRegex(V4BlockError, "Duplicate"):
            build_block_v4(
                height=block["height"], parent_hash=block["parent_hash"],
                proposer_id=block["proposer_id"],
                transactions=block["transactions"],
            )


if __name__ == "__main__":
    unittest.main()
