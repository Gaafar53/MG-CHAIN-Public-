import copy
import unittest

from mg_chain_numeric import UINT256_MAX
from mg_chain_state_v2 import (
    V2ValidationError, apply_transfer_v2, build_block_v2,
    execute_block_v2, state_root_v2, transaction_id_v2,
    validate_block_v2, validate_state_v2,
)

A = "mg1-alice"
B = "mg1-bob"
PROPOSER = "mgp1-" + "1" * 64
PARENT = "a" * 64


def genesis():
    return {
        "protocol_version": 2,
        "accounts": {
            A: {"balance": str(5 * 10**18), "nonce": "0"},
            B: {"balance": "0", "nonce": "0"},
        },
        "total_supply": str(5 * 10**18),
    }


def transfer(amount="1", nonce="1"):
    payload = {"sender": A, "recipient": B, "amount": amount, "nonce": nonce}
    return {"tx_id": transaction_id_v2("transfer", payload),
            "type": "transfer", "payload": payload}


class V2StateTests(unittest.TestCase):
    def test_whole_mg_transfer_exceeds_v1_safe_integer_but_executes_in_v2(self):
        state = genesis()
        tx = transfer(amount=str(10**18))
        result = apply_transfer_v2(state, tx["payload"])
        self.assertEqual(result["accounts"][A]["balance"], str(4 * 10**18))
        self.assertEqual(result["accounts"][B]["balance"], str(10**18))
        self.assertEqual(state["accounts"][A]["balance"], str(5 * 10**18))

    def test_uint256_max_is_supported_without_float_conversion(self):
        state = {
            "protocol_version": 2,
            "accounts": {A: {"balance": str(UINT256_MAX), "nonce": "0"}},
            "total_supply": str(UINT256_MAX),
        }
        self.assertTrue(validate_state_v2(state))
        self.assertEqual(state_root_v2(state), state_root_v2(copy.deepcopy(state)))

    def test_invalid_numeric_strings_rejected(self):
        for bad in ("01", "+1", "-1", "1.0", "1e3", 1, True):
            state = genesis()
            state["accounts"][A]["balance"] = bad
            with self.subTest(bad=bad), self.assertRaises(V2ValidationError):
                validate_state_v2(state)

    def test_transfer_rejects_bad_nonce_and_insufficient_funds(self):
        state = genesis()
        with self.assertRaisesRegex(V2ValidationError, "nonce"):
            apply_transfer_v2(state, {"sender": A, "recipient": B,
                                      "amount": "1", "nonce": "2"})
        with self.assertRaisesRegex(V2ValidationError, "Insufficient"):
            apply_transfer_v2(state, {"sender": A, "recipient": B,
                                      "amount": str(6 * 10**18), "nonce": "1"})

    def test_v2_block_executes_deterministically_and_uses_distinct_domain(self):
        state = genesis()
        tx = transfer(amount="1000000000000000000")
        block = build_block_v2(height=1, parent_hash=PARENT,
                               proposer_id=PROPOSER, transactions=[tx])
        validated = validate_block_v2(
            block, expected_height=1, expected_parent_hash=PARENT)
        self.assertTrue(validated["valid"])
        first = execute_block_v2(
            block, state, expected_height=1, expected_parent_hash=PARENT)
        second = execute_block_v2(
            block, state, expected_height=1, expected_parent_hash=PARENT)
        self.assertEqual(first["state_root"], second["state_root"])
        self.assertTrue(first["supply_conserved"])
        self.assertFalse(first["finalized"])
        self.assertEqual(first["state"]["accounts"][B]["balance"], str(10**18))

    def test_block_rejects_wrong_version_parent_and_mutation(self):
        block = build_block_v2(height=1, parent_hash=PARENT,
                               proposer_id=PROPOSER, transactions=[])
        wrong = dict(block, protocol_version=1)
        with self.assertRaises(V2ValidationError):
            validate_block_v2(wrong, expected_height=1, expected_parent_hash=PARENT)
        with self.assertRaises(V2ValidationError):
            validate_block_v2(block, expected_height=1, expected_parent_hash="b" * 64)
        mutated = copy.deepcopy(block)
        mutated["height"] = 2
        with self.assertRaises(V2ValidationError):
            validate_block_v2(mutated, expected_height=2, expected_parent_hash=PARENT)

    def test_published_v2_golden_hash_vectors(self):
        tx = transfer(amount="1000000000000000000", nonce="1")
        block = build_block_v2(
            height=1, parent_hash=PARENT, proposer_id=PROPOSER,
            transactions=[tx],
        )
        result = execute_block_v2(
            block, genesis(), expected_height=1, expected_parent_hash=PARENT,
        )
        self.assertEqual(
            tx["tx_id"],
            "ec3520d286577a9c0249bb46068330c21b0334fc7526b29900f56d38b7f50348",
        )
        self.assertEqual(
            block["block_hash"],
            "400f04a85e73ffab220d1c0fdc743ba9b1bfe8a1ab89d4e0e05be649b9c0dbf0",
        )
        self.assertEqual(
            result["state_root"],
            "200da1b9729f2f85cb601dd900ec7dd254c205a06d56acb4dc119fe2946e32ca",
        )

    def test_v1_and_v2_state_roots_are_domain_separated(self):
        from mg_chain_state import state_root
        v1_state = {"accounts": {A: {"balance": 5, "nonce": 0}},
                    "total_supply": 5}
        v2_state = {
            "protocol_version": 2,
            "accounts": {A: {"balance": "5", "nonce": "0"}},
            "total_supply": "5",
        }
        self.assertNotEqual(state_root(v1_state), state_root_v2(v2_state))


if __name__ == "__main__":
    unittest.main()
