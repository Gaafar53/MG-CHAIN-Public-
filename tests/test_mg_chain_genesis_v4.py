import copy
import base64
import json
from pathlib import Path
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_signed_transaction_v4 import derive_address_v4
from mg_chain_genesis_v4 import (
    V4GenesisError,
    build_genesis_manifest_v4,
    genesis_hash_v4,
    genesis_state_root_v4,
    genesis_state_v4,
    validate_genesis_manifest_v4,
)


class V4GenesisTests(unittest.TestCase):
    def setUp(self):
        self.alice = derive_address_v4(
            SigningKey.from_secret_exponent(71, curve=NIST256p)
            .get_verifying_key().to_der()
        )
        self.bob = derive_address_v4(
            SigningKey.from_secret_exponent(73, curve=NIST256p)
            .get_verifying_key().to_der()
        )

    def manifest(self):
        return build_genesis_manifest_v4(
            total_supply="1000", allocations={self.bob: "300", self.alice: "700"}
        )

    def test_manifest_is_canonical_and_builds_valid_initial_state(self):
        manifest = self.manifest()
        self.assertTrue(validate_genesis_manifest_v4(manifest))
        self.assertEqual(list(manifest["allocations"]), sorted([self.alice, self.bob]))
        state = genesis_state_v4(manifest)
        self.assertEqual(state["accounts"][self.alice], {"balance": "700", "nonce": "0"})
        self.assertEqual(state["accounts"][self.bob], {"balance": "300", "nonce": "0"})
        self.assertEqual(state["total_supply"], "1000")
        self.assertEqual(len(genesis_hash_v4(manifest)), 64)
        self.assertEqual(len(genesis_state_root_v4(manifest)), 64)

    def test_manifest_hash_and_root_are_deterministic(self):
        first = self.manifest()
        second = self.manifest()
        self.assertEqual(genesis_hash_v4(first), genesis_hash_v4(second))
        self.assertEqual(genesis_state_root_v4(first), genesis_state_root_v4(second))

    def test_shared_golden_vector_matches_python_implementation(self):
        vector_path = Path(__file__).with_name("v4_genesis_vector.json")
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        manifest = vector["manifest"]
        self.assertEqual(
            derive_address_v4(base64.b64decode(vector["public_keys_der_base64"]["alice"])),
            "mg4-c088696d11546bcfee079bfa5ee4460426b1e6b8976a48e693e9f9f45a19730d",
        )
        self.assertEqual(
            derive_address_v4(base64.b64decode(vector["public_keys_der_base64"]["bob"])),
            "mg4-36c6232ed072dcdcb81bbc58396f61918d1a29075c7b4bc59929323fed5e012d",
        )
        self.assertEqual(genesis_hash_v4(manifest), vector["expected"]["genesis_hash"])
        self.assertEqual(genesis_state_root_v4(manifest), vector["expected"]["state_root"])

    def test_allocation_sum_must_equal_explicit_total_supply(self):
        with self.assertRaisesRegex(V4GenesisError, "does not equal"):
            build_genesis_manifest_v4(
                total_supply="999", allocations={self.alice: "1000"}
            )

    def test_zero_invalid_or_noncanonical_allocations_are_rejected(self):
        for amount in ("0", "01", "-1", 1):
            with self.subTest(amount=amount):
                with self.assertRaises(V4GenesisError):
                    build_genesis_manifest_v4(
                        total_supply="1", allocations={self.alice: amount}
                    )

    def test_wrong_address_and_empty_allocation_map_are_rejected(self):
        with self.assertRaises(V4GenesisError):
            build_genesis_manifest_v4(total_supply="1", allocations={"alice": "1"})
        with self.assertRaises(V4GenesisError):
            build_genesis_manifest_v4(total_supply="0", allocations={})

    def test_manifest_mutation_is_detected_by_validation_and_hashing(self):
        manifest = self.manifest()
        manifest["chain_id"] += 1
        with self.assertRaises(V4GenesisError):
            validate_genesis_manifest_v4(manifest)
        with self.assertRaises(V4GenesisError):
            genesis_hash_v4(manifest)


if __name__ == "__main__":
    unittest.main()
