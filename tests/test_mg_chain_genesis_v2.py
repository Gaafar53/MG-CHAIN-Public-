import copy
import json
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_certificate import validator_id
from mg_chain_genesis_v2 import (
    GenesisManifestError, build_genesis_manifest, genesis_manifest_hash,
    genesis_state, validate_genesis_manifest,
)
from mg_chain_state_v2 import validate_state_v2


def validator_keys():
    result = {}
    for exponent in range(1, 5):
        key = SigningKey.from_secret_exponent(exponent, curve=NIST256p)
        der = key.get_verifying_key().to_der()
        result[validator_id(der)] = der
    return result


def manifest():
    return build_genesis_manifest(
        total_supply="5000000000000000000",
        allocations={
            "mg1-alice": "3000000000000000000",
            "mg1-bob": "2000000000000000000",
        },
        validator_public_keys=validator_keys(),
        activation_height=1,
    )


class V2GenesisManifestTests(unittest.TestCase):
    def test_shared_manifest_fixture_matches_published_hash(self):
        fixture = json.loads(
            Path(__file__).with_name("v2_genesis_manifest.json").read_text()
        )
        self.assertTrue(validate_genesis_manifest(fixture))
        self.assertEqual(
            genesis_manifest_hash(fixture),
            "5bc1332794746387f6a829d30b1bd47d414b9ab42131f87044ec78a1968a5150",
        )

    def test_manifest_is_deterministic_and_hash_is_stable(self):
        first = manifest()
        second = manifest()
        self.assertEqual(first, second)
        self.assertEqual(genesis_manifest_hash(first), genesis_manifest_hash(second))
        self.assertEqual(
            genesis_manifest_hash(first),
            "5bc1332794746387f6a829d30b1bd47d414b9ab42131f87044ec78a1968a5150",
        )

    def test_manifest_builds_valid_detached_v2_state(self):
        candidate = manifest()
        state = genesis_state(candidate)
        self.assertTrue(validate_state_v2(state))
        state["accounts"]["mg1-alice"]["balance"] = "0"
        self.assertEqual(candidate["allocations"]["mg1-alice"], "3000000000000000000")

    def test_rejects_allocation_supply_mismatch(self):
        with self.assertRaises(GenesisManifestError):
            build_genesis_manifest(
                total_supply="10",
                allocations={"mg1-alice": "9"},
                validator_public_keys=validator_keys(),
            )

    def test_rejects_invalid_validator_set_size(self):
        keys = validator_keys()
        keys.pop(next(iter(keys)))
        with self.assertRaises(GenesisManifestError):
            build_genesis_manifest(
                total_supply="1", allocations={"mg1-alice": "1"},
                validator_public_keys=keys,
            )

    def test_rejects_validator_identity_key_mismatch(self):
        keys = validator_keys()
        identity, der = next(iter(keys.items()))
        keys.pop(identity)
        keys["mgp1-" + "0" * 64] = der
        with self.assertRaises(GenesisManifestError):
            build_genesis_manifest(
                total_supply="1", allocations={"mg1-alice": "1"},
                validator_public_keys=keys,
            )

    def test_rejects_mutated_manifest(self):
        candidate = manifest()
        candidate["activation_height"] = 0
        with self.assertRaises(GenesisManifestError):
            validate_genesis_manifest(candidate)

    def test_rejects_noncanonical_amount(self):
        with self.assertRaises(GenesisManifestError):
            build_genesis_manifest(
                total_supply="01", allocations={"mg1-alice": "01"},
                validator_public_keys=validator_keys(),
            )


if __name__ == "__main__":
    unittest.main()
