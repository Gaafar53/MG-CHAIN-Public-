import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mg_chain_checkpoint_record_v2 import checkpoint_record_hash_v2
from mg_chain_witness_quorum_v2 import verify_witness_quorum_v2
from mg_chain_witness_recovery_adapter_v2 import (
    trusted_recovery_tip_from_witness_quorum_v2,
)


CHAIN_ID = 7737005
GENESIS = "a" * 64
DOMAIN = b"MG-CHAIN-V2-WITNESS-HEAD-PIN\x00"


class V2WitnessQuorumRecoveryIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.record = {
            "schema_version": 1,
            "chain_id": CHAIN_ID,
            "genesis_hash": GENESIS,
            "height": 9,
            "block_hash": "c" * 64,
            "sequence": 12,
            "previous_record_hash": "d" * 64,
        }
        self.pin = {
            "chain_id": CHAIN_ID,
            "genesis_hash": GENESIS,
            "sequence": 12,
            "record_hash": checkpoint_record_hash_v2(
                self.record,
                expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            ),
        }
        self.private_keys = {
            f"witness-{index}": Ed25519PrivateKey.generate()
            for index in range(4)
        }
        self.public_keys = {
            witness_id: key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            for witness_id, key in self.private_keys.items()
        }

    def signed_quorum_result(self, witness_ids):
        message = DOMAIN + json.dumps(
            self.pin, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
        signatures = [
            {
                "witness_id": witness_id,
                "signature": self.private_keys[witness_id].sign(message).hex(),
            }
            for witness_id in witness_ids
        ]
        return verify_witness_quorum_v2(
            self.pin, signatures, self.public_keys,
            expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        )

    def test_real_three_of_four_signatures_feed_exact_recovery_tip(self):
        verified = self.signed_quorum_result(
            ["witness-0", "witness-1", "witness-2"]
        )
        tip = trusted_recovery_tip_from_witness_quorum_v2(
            self.pin, self.record, verified,
            expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        )
        self.assertEqual(tip, {
            "height": self.record["height"],
            "block_hash": self.record["block_hash"],
        })

    def test_four_of_four_signatures_feed_exact_recovery_tip(self):
        verified = self.signed_quorum_result(list(self.private_keys))
        tip = trusted_recovery_tip_from_witness_quorum_v2(
            self.pin, self.record, verified,
            expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        )
        self.assertEqual(tip["height"], 9)
        self.assertEqual(tip["block_hash"], "c" * 64)

    def test_modified_checkpoint_record_is_rejected_after_valid_quorum(self):
        verified = self.signed_quorum_result(
            ["witness-0", "witness-1", "witness-2"]
        )
        altered = dict(self.record, block_hash="e" * 64)
        with self.assertRaisesRegex(ValueError, "does not match"):
            trusted_recovery_tip_from_witness_quorum_v2(
                self.pin, altered, verified,
                expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            )

    def test_invalid_quorum_never_produces_recovery_tip(self):
        message = DOMAIN + json.dumps(
            self.pin, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
        signatures = [
            {
                "witness_id": witness_id,
                "signature": self.private_keys[witness_id].sign(message).hex(),
            }
            for witness_id in ["witness-0", "witness-1"]
        ]
        with self.assertRaises(ValueError):
            verified = verify_witness_quorum_v2(
                self.pin, signatures, self.public_keys,
                expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            )
            trusted_recovery_tip_from_witness_quorum_v2(
                self.pin, self.record, verified,
                expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            )


if __name__ == "__main__":
    unittest.main()
