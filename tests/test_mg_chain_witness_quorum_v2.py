import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mg_chain_witness_quorum_v2 import (
    V2WitnessQuorumError,
    verify_witness_quorum_v2,
)


CHAIN_ID = 7737005
GENESIS = "a" * 64
PIN = {
    "chain_id": CHAIN_ID,
    "genesis_hash": GENESIS,
    "sequence": 12,
    "record_hash": "b" * 64,
}


class WitnessQuorumVerifierTests(unittest.TestCase):
    def setUp(self):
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
        self.message = (
            b'MG-CHAIN-V2-WITNESS-HEAD-PIN\x00'
            + b'{"chain_id":7737005,"genesis_hash":"'
            + GENESIS.encode("ascii")
            + b'","record_hash":"'
            + ( "b" * 64 ).encode("ascii")
            + b'","sequence":12}'
        )

    def signatures_for(self, witness_ids, message=None):
        payload = self.message if message is None else message
        return [
            {
                "witness_id": witness_id,
                "signature": self.private_keys[witness_id].sign(payload).hex(),
            }
            for witness_id in witness_ids
        ]

    def verify(self, signatures, pin=None, keys=None):
        return verify_witness_quorum_v2(
            PIN if pin is None else pin,
            signatures,
            self.public_keys if keys is None else keys,
            expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        )

    def test_three_distinct_valid_signatures_reach_quorum(self):
        result = self.verify(self.signatures_for(
            ["witness-0", "witness-1", "witness-2"]
        ))
        self.assertTrue(result["quorum_verified"])
        self.assertEqual(result["signature_count"], 3)
        self.assertEqual(result["required_quorum"], 3)
        self.assertEqual(result["witness_count"], 4)
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])

    def test_four_valid_signatures_are_accepted(self):
        result = self.verify(self.signatures_for(list(self.private_keys)))
        self.assertEqual(result["signature_count"], 4)

    def test_two_signatures_are_rejected(self):
        with self.assertRaisesRegex(V2WitnessQuorumError, "At least three"):
            self.verify(self.signatures_for(["witness-0", "witness-1"]))

    def test_duplicate_witness_identity_is_rejected(self):
        signature = self.signatures_for(["witness-0"])[0]
        evidence = [
            signature, dict(signature),
            *self.signatures_for(["witness-1", "witness-2"]),
        ]
        with self.assertRaisesRegex(V2WitnessQuorumError, "Duplicate"):
            self.verify(evidence)

    def test_unknown_witness_is_rejected(self):
        evidence = self.signatures_for(
            ["witness-0", "witness-1", "witness-2"]
        )
        evidence[2]["witness_id"] = "untrusted-witness"
        with self.assertRaisesRegex(V2WitnessQuorumError, "unknown witness"):
            self.verify(evidence)

    def test_invalid_signature_is_rejected(self):
        evidence = self.signatures_for(
            ["witness-0", "witness-1", "witness-2"]
        )
        evidence[1]["signature"] = "0" * 128
        with self.assertRaisesRegex(V2WitnessQuorumError, "verification failed"):
            self.verify(evidence)

    def test_signatures_for_another_pin_are_rejected(self):
        other_message = self.message + b"changed"
        evidence = self.signatures_for(
            ["witness-0", "witness-1", "witness-2"],
            message=other_message,
        )
        with self.assertRaisesRegex(V2WitnessQuorumError, "verification failed"):
            self.verify(evidence)

    def test_wrong_chain_identity_is_rejected(self):
        pin = dict(PIN, chain_id=CHAIN_ID + 1)
        with self.assertRaisesRegex(V2WitnessQuorumError, "chain ID mismatch"):
            self.verify(self.signatures_for(
                ["witness-0", "witness-1", "witness-2"]
            ), pin=pin)

    def test_boolean_sequence_is_rejected(self):
        pin = dict(PIN, sequence=True)
        with self.assertRaisesRegex(V2WitnessQuorumError, "sequence is invalid"):
            self.verify(self.signatures_for(
                ["witness-0", "witness-1", "witness-2"]
            ), pin=pin)

    def test_trust_bundle_must_have_exactly_four_keys(self):
        keys = dict(list(self.public_keys.items())[:3])
        with self.assertRaisesRegex(V2WitnessQuorumError, "exactly four"):
            self.verify(self.signatures_for(
                ["witness-0", "witness-1", "witness-2"]
            ), keys=keys)

    def test_duplicate_public_keys_cannot_count_as_independent_witnesses(self):
        keys = dict(self.public_keys)
        keys["witness-3"] = keys["witness-0"]
        with self.assertRaisesRegex(V2WitnessQuorumError, "duplicate public keys"):
            self.verify(self.signatures_for(
                ["witness-0", "witness-1", "witness-2"]
            ), keys=keys)

    def test_malformed_public_key_is_rejected(self):
        keys = dict(self.public_keys)
        keys["witness-3"] = b"short"
        with self.assertRaisesRegex(V2WitnessQuorumError, "32 raw bytes"):
            self.verify(self.signatures_for(
                ["witness-0", "witness-1", "witness-2"]
            ), keys=keys)

    def test_malformed_signature_schema_is_rejected(self):
        evidence = self.signatures_for(
            ["witness-0", "witness-1", "witness-2"]
        )
        evidence[0]["extra"] = "not-allowed"
        with self.assertRaisesRegex(V2WitnessQuorumError, "invalid schema"):
            self.verify(evidence)


if __name__ == "__main__":
    unittest.main()
