import copy
import unittest

from mg_chain_block import _block_hash_fields, transaction_id
from mg_chain_state import (
    StateTransitionError, apply_transfer, execute_block, state_root, validate_state,
)


class MGChainStateTests(unittest.TestCase):
    def setUp(self):
        self.state = {
            "accounts": {
                "mg1-alice": {"balance": 1000, "nonce": 0},
                "mg1-bob": {"balance": 250, "nonce": 0},
            },
            "total_supply": 1250,
        }
        self.parent = "a" * 64

    def transfer(self, sender="mg1-alice", recipient="mg1-bob", amount=125, nonce=1):
        return {
            "sender": sender,
            "recipient": recipient,
            "amount": amount,
            "nonce": nonce,
        }

    def make_block(self, payloads):
        txs = []
        for payload in payloads:
            txs.append({
                "type": "transfer",
                "payload": payload,
                "tx_id": transaction_id("transfer", payload),
            })
        block = {
            "network": "MG-CHAIN",
            "chain_id": 7737005,
            "height": 2,
            "parent_hash": self.parent,
            "proposer_id": "mgp1-" + ("1" * 64),
            "transactions": txs,
        }
        block["block_hash"] = _block_hash_fields(block)
        return block

    def test_valid_transfer_conserves_supply(self):
        updated = apply_transfer(self.state, self.transfer())
        self.assertEqual(updated["accounts"]["mg1-alice"]["balance"], 875)
        self.assertEqual(updated["accounts"]["mg1-bob"]["balance"], 375)
        self.assertEqual(updated["total_supply"], 1250)
        self.assertTrue(validate_state(updated))

    def test_input_state_is_not_mutated(self):
        original = copy.deepcopy(self.state)
        apply_transfer(self.state, self.transfer())
        self.assertEqual(self.state, original)

    def test_insufficient_balance_rejected(self):
        with self.assertRaisesRegex(StateTransitionError, "Insufficient"):
            apply_transfer(self.state, self.transfer(amount=1001))

    def test_wrong_nonce_rejected(self):
        with self.assertRaisesRegex(StateTransitionError, "nonce"):
            apply_transfer(self.state, self.transfer(nonce=2))

    def test_v1_rejects_one_whole_mg_in_base_units(self):
        one_mg_base_units = 10 ** 18
        with self.assertRaisesRegex(StateTransitionError, "positive integer base-unit"):
            apply_transfer(self.state, self.transfer(amount=one_mg_base_units))

        oversized = {
            "accounts": {"mg1-alice": {"balance": one_mg_base_units, "nonce": 0}},
            "total_supply": one_mg_base_units,
        }
        with self.assertRaisesRegex(StateTransitionError, "Invalid total supply"):
            validate_state(oversized)

    def test_zero_and_boolean_amount_rejected(self):
        for amount in (0, True, -1):
            with self.subTest(amount=amount):
                with self.assertRaises(StateTransitionError):
                    apply_transfer(self.state, self.transfer(amount=amount))

    def test_unknown_sender_rejected(self):
        with self.assertRaisesRegex(StateTransitionError, "does not exist"):
            apply_transfer(self.state, self.transfer(sender="mg1-carol"))

    def test_supply_mismatch_rejected(self):
        invalid = copy.deepcopy(self.state)
        invalid["total_supply"] += 1
        with self.assertRaisesRegex(StateTransitionError, "does not equal"):
            validate_state(invalid)

    def test_deterministic_state_root(self):
        self.assertEqual(state_root(self.state), state_root(copy.deepcopy(self.state)))

    def test_execute_block_applies_ordered_transfers(self):
        p1 = self.transfer(amount=100, nonce=1)
        p2 = self.transfer(sender="mg1-bob", recipient="mg1-alice", amount=40, nonce=1)
        result = execute_block(
            self.make_block([p1, p2]), self.state,
            expected_height=2, expected_parent_hash=self.parent,
        )
        self.assertEqual(result["state"]["accounts"]["mg1-alice"]["balance"], 940)
        self.assertEqual(result["state"]["accounts"]["mg1-bob"]["balance"], 310)
        self.assertTrue(result["supply_conserved"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["persisted"])

    def test_invalid_later_transaction_rejects_entire_block(self):
        original = copy.deepcopy(self.state)
        p1 = self.transfer(amount=100, nonce=1)
        p2 = self.transfer(amount=2000, nonce=2)
        with self.assertRaisesRegex(StateTransitionError, "Transaction 1"):
            execute_block(
                self.make_block([p1, p2]), self.state,
                expected_height=2, expected_parent_hash=self.parent,
            )
        self.assertEqual(self.state, original)

    def test_unsupported_transaction_type_rejected(self):
        block = self.make_block([])
        tx_payload = {"sender": "mg1-alice", "recipient": "mg1-bob", "amount": 1, "nonce": 1}
        tx = {"type": "mint", "payload": tx_payload, "tx_id": transaction_id("mint", tx_payload)}
        block["transactions"] = [tx]
        block["block_hash"] = _block_hash_fields(block)
        with self.assertRaisesRegex(StateTransitionError, "Unsupported"):
            execute_block(
                block, self.state,
                expected_height=2, expected_parent_hash=self.parent,
            )


if __name__ == "__main__":
    unittest.main()
