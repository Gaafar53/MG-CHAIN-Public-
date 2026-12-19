import hashlib
import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mg_chain_witness_coordinator_v2 import (
    V2WitnessCoordinatorError,
    coordinate_witness_receipts_v2,
)


CHAIN_ID = 7737005
GENESIS = "a" * 64
ENTRY_DOMAIN = b"MG-CHAIN-V2-WITNESS-JOURNAL-ENTRY\\x00"
HASH_DOMAIN = b"MG-CHAIN-V2-WITNESS-JOURNAL-HASH\\x00"


class WitnessCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.keys = {f"witness-{i}": Ed25519PrivateKey.generate() for i in range(4)}
        self.public_keys = {
            witness_id: key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            for witness_id, key in self.keys.items()
        }

    def receipt(self, witness_id, sequence=7, record_hash="b" * 64):
        entry = {
            "journal_sequence": sequence,
            "witness_id": witness_id,
            "chain_id": CHAIN_ID,
            "genesis_hash": GENESIS,
            "pin_sequence": sequence,
            "record_hash": record_hash,
            "previous_entry_hash": None if sequence == 0 else "c" * 64,
        }
        encoded = json.dumps(
            entry, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
        signature = self.keys[witness_id].sign(ENTRY_DOMAIN + encoded)
        digest = hashlib.sha256(HASH_DOMAIN + encoded + signature).hexdigest()
        return {**entry, "signature": signature.hex(), "entry_hash": digest}

    def coordinate(self, receipts, keys=None):
        return coordinate_witness_receipts_v2(
            receipts, self.public_keys if keys is None else keys,
            expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        )

    def test_three_matching_receipts_reach_quorum(self):
        receipts = [self.receipt(f"witness-{i}") for i in range(3)]
        result = self.coordinate(receipts)
        self.assertTrue(result["quorum_verified"])
        self.assertEqual(result["signature_count"], 3)
        self.assertEqual(result["sequence"], 7)
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])

    def test_four_matching_receipts_are_accepted(self):
        result = self.coordinate([self.receipt(f"witness-{i}") for i in range(4)])
        self.assertEqual(result["signature_count"], 4)
        self.assertEqual(result["minority_receipt_count"], 0)

    def test_one_valid_divergent_receipt_is_minority_evidence(self):
        receipts = [
            self.receipt("witness-0", record_hash="b" * 64),
            self.receipt("witness-1", record_hash="b" * 64),
            self.receipt("witness-2", record_hash="b" * 64),
            self.receipt("witness-3", record_hash="d" * 64),
        ]
        result = self.coordinate(receipts)
        self.assertEqual(result["signature_count"], 3)
        self.assertEqual(result["minority_receipt_count"], 1)
        self.assertEqual(result["record_hash"], "b" * 64)

    def test_two_against_two_has_no_quorum(self):
        receipts = [
            self.receipt("witness-0", record_hash="b" * 64),
            self.receipt("witness-1", record_hash="b" * 64),
            self.receipt("witness-2", record_hash="d" * 64),
            self.receipt("witness-3", record_hash="d" * 64),
        ]
        with self.assertRaisesRegex(V2WitnessCoordinatorError, "No unique"):
            self.coordinate(receipts)

    def test_two_receipts_are_rejected(self):
        with self.assertRaisesRegex(V2WitnessCoordinatorError, "Three or four"):
            self.coordinate([self.receipt("witness-0"), self.receipt("witness-1")])

    def test_duplicate_identity_is_rejected(self):
        receipt = self.receipt("witness-0")
        with self.assertRaisesRegex(V2WitnessCoordinatorError, "Duplicate"):
            self.coordinate([receipt, dict(receipt), self.receipt("witness-1")])

    def test_invalid_signature_is_rejected(self):
        receipts = [self.receipt(f"witness-{i}") for i in range(3)]
        receipts[1]["signature"] = "0" * 128
        with self.assertRaisesRegex(V2WitnessCoordinatorError, "signature verification"):
            self.coordinate(receipts)

    def test_entry_hash_tampering_is_rejected(self):
        receipts = [self.receipt(f"witness-{i}") for i in range(3)]
        receipts[0]["entry_hash"] = "f" * 64
        with self.assertRaisesRegex(V2WitnessCoordinatorError, "entry hash mismatch"):
            self.coordinate(receipts)

    def test_wrong_chain_is_rejected(self):
        receipts = [self.receipt(f"witness-{i}") for i in range(3)]
        receipts[0]["chain_id"] += 1
        with self.assertRaisesRegex(V2WitnessCoordinatorError, "chain identity mismatch"):
            self.coordinate(receipts)

    def test_duplicate_public_keys_are_rejected(self):
        keys = dict(self.public_keys)
        keys["witness-3"] = keys["witness-0"]
        with self.assertRaisesRegex(V2WitnessCoordinatorError, "duplicate public keys"):
            self.coordinate(
                [self.receipt(f"witness-{i}") for i in range(3)], keys=keys
            )

    def test_extra_receipt_fields_are_rejected(self):
        receipts = [self.receipt(f"witness-{i}") for i in range(3)]
        receipts[0]["rollback_resistant"] = True
        with self.assertRaisesRegex(V2WitnessCoordinatorError, "invalid schema"):
            self.coordinate(receipts)


if __name__ == "__main__":
    unittest.main()
