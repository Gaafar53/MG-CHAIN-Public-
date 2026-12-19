import copy
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import validator_id_v3
from mg_chain_genesis_v3 import (
    V3GenesisError, build_genesis_manifest_v3, genesis_manifest_hash_v3,
    genesis_state_v3, genesis_state_root_v3, validate_genesis_manifest_v3,
)


def validator_keys():
    result = {}
    for exponent in range(1, 5):
        key = SigningKey.from_secret_exponent(exponent, curve=NIST256p)
        der = key.get_verifying_key().to_der()
        result[validator_id_v3(der)] = der
    return result


def manifest():
    return build_genesis_manifest_v3(
        total_supply="1000",
        allocations={"mg3-test-alice": "600", "mg3-test-bob": "400"},
        validator_public_keys=validator_keys(),
    )


class V3LocalGenesisTests(unittest.TestCase):
    def test_manifest_and_state_are_deterministic(self):
        first = manifest()
        second = manifest()
        self.assertEqual(first, second)
        self.assertEqual(genesis_manifest_hash_v3(first),
                         genesis_manifest_hash_v3(second))
        self.assertEqual(genesis_state_root_v3(genesis_state_v3(first)),
                         genesis_state_root_v3(genesis_state_v3(second)))

    def test_state_has_exact_supply_and_zero_nonces(self):
        state = genesis_state_v3(manifest())
        self.assertEqual(state["protocol_version"], 3)
        self.assertEqual(state["total_supply"], "1000")
        self.assertEqual(state["accounts"]["mg3-test-alice"],
                         {"balance": "600", "nonce": "0"})
        self.assertEqual(state["accounts"]["mg3-test-bob"],
                         {"balance": "400", "nonce": "0"})

    def test_rejects_production_looking_or_unapproved_account_ids(self):
        with self.assertRaisesRegex(V3GenesisError, "mg3-test"):
            build_genesis_manifest_v3(
                total_supply="1", allocations={"mg1-alice": "1"},
                validator_public_keys=validator_keys(),
            )

    def test_rejects_supply_mismatch_and_noncanonical_amounts(self):
        with self.assertRaises(V3GenesisError):
            build_genesis_manifest_v3(
                total_supply="10", allocations={"mg3-test-a": "9"},
                validator_public_keys=validator_keys(),
            )
        with self.assertRaises(V3GenesisError):
            build_genesis_manifest_v3(
                total_supply="01", allocations={"mg3-test-a": "01"},
                validator_public_keys=validator_keys(),
            )

    def test_rejects_invalid_validator_count_and_identity(self):
        keys = validator_keys()
        keys.pop(next(iter(keys)))
        with self.assertRaises(V3GenesisError):
            build_genesis_manifest_v3(
                total_supply="1", allocations={"mg3-test-a": "1"},
                validator_public_keys=keys,
            )
        keys = validator_keys()
        identity, der = next(iter(keys.items()))
        keys.pop(identity)
        keys["mgp1-" + "0" * 64] = der
        with self.assertRaises(V3GenesisError):
            build_genesis_manifest_v3(
                total_supply="1", allocations={"mg3-test-a": "1"},
                validator_public_keys=keys,
            )

    def test_rejects_mutated_manifest_and_state(self):
        candidate = manifest()
        candidate["protocol_version"] = 2
        with self.assertRaises(V3GenesisError):
            validate_genesis_manifest_v3(candidate)
        state = genesis_state_v3(manifest())
        state["accounts"]["mg3-test-alice"]["nonce"] = "1"
        with self.assertRaises(V3GenesisError):
            genesis_state_root_v3(state)

    def test_v3_domains_are_distinct(self):
        from mg_chain_genesis_v3 import GENESIS_DOMAIN_V3, STATE_DOMAIN_V3
        self.assertEqual(GENESIS_DOMAIN_V3, b"MG-CHAIN-GENESIS-MANIFEST-v3\\x00")
        self.assertEqual(STATE_DOMAIN_V3, b"MG-CHAIN-GENESIS-STATE-v3\\x00")


if __name__ == "__main__":
    unittest.main()
