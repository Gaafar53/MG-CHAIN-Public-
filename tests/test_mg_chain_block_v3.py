import copy
import unittest

from mg_chain_genesis_v3 import build_genesis_manifest_v3, genesis_state_v3
from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import validator_id_v3
from mg_chain_block_v3 import (
    BLOCK_DOMAIN_V3, V3BlockExecutionError, build_block_v3,
    validate_block_execution_v3,
)
from mg_chain_v3_execution import build_transfer_v3


def parent_state():
    keys = {}
    for i in range(1, 5):
        key = SigningKey.from_secret_exponent(i, curve=NIST256p)
        der = key.get_verifying_key().to_der()
        keys[validator_id_v3(der)] = der
    manifest = build_genesis_manifest_v3(
        total_supply="1000",
        allocations={"mg3-test-alice": "800", "mg3-test-bob": "200"},
        validator_public_keys=keys,
    )
    return genesis_state_v3(manifest)


def transfer():
    return build_transfer_v3(sender="mg3-test-alice",
                             recipient="mg3-test-bob", amount="25", nonce="1")


class V3BlockExecutionBindingTests(unittest.TestCase):
    def test_block_hash_binds_execution_state_root(self):
        state = parent_state()
        candidate = build_block_v3(
            parent_state=state, height=1, round_number=0,
            parent_hash="a" * 64, proposer_id="mgp1-" + "1" * 64,
            transactions=[transfer()],
        )
        result = validate_block_execution_v3(
            candidate["block"], state, expected_height=1,
            expected_parent_hash="a" * 64,
        )
        self.assertTrue(result["valid"])
        self.assertEqual(result["state_root"], candidate["block"]["state_root"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])

    def test_rejects_mutated_state_root_even_with_recomputed_block_hash(self):
        from mg_chain_block_v3 import _hash_fields
        state = parent_state()
        candidate = build_block_v3(
            parent_state=state, height=1, round_number=0,
            parent_hash="a" * 64, proposer_id="mgp1-" + "1" * 64,
            transactions=[transfer()],
        )["block"]
        mutated = copy.deepcopy(candidate)
        mutated["state_root"] = "b" * 64
        mutated["block_hash"] = _hash_fields(mutated)
        with self.assertRaisesRegex(V3BlockExecutionError, "state root"):
            validate_block_execution_v3(
                mutated, state, expected_height=1, expected_parent_hash="a" * 64)

    def test_rejects_wrong_parent_height_and_protocol(self):
        state = parent_state()
        block = build_block_v3(
            parent_state=state, height=1, round_number=0,
            parent_hash="a" * 64, proposer_id="mgp1-" + "1" * 64,
            transactions=[],
        )["block"]
        with self.assertRaises(V3BlockExecutionError):
            validate_block_execution_v3(block, state, expected_height=2,
                                        expected_parent_hash="a" * 64)
        with self.assertRaises(V3BlockExecutionError):
            validate_block_execution_v3(block, state, expected_height=1,
                                        expected_parent_hash="c" * 64)
        wrong = dict(block, protocol_version=2)
        with self.assertRaises(V3BlockExecutionError):
            validate_block_execution_v3(wrong, state, expected_height=1,
                                        expected_parent_hash="a" * 64)

    def test_block_hash_domain_is_null_terminated_v3(self):
        self.assertEqual(BLOCK_DOMAIN_V3, b"MG-CHAIN-BLOCK-v3\\x00")


if __name__ == "__main__":
    unittest.main()
