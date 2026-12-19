"""Four-process-style local integration tests for V2 witness journals.

Each witness gets a distinct SQLite file and Ed25519 key. This test harness
models separate local processes but does NOT prove independent operators,
machines, storage domains, rollback resistance, or finality.
"""
import hashlib
import json
import os
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mg_chain_witness_journal_v2 import SQLiteWitnessJournalV2
from mg_chain_witness_quorum_v2 import (
    V2WitnessQuorumError,
    verify_witness_quorum_v2,
)

CHAIN_ID = 7737005
GENESIS = "a" * 64
DOMAIN = b"MG-CHAIN-V2-WITNESS-HEAD-PIN\\x00"


def canonical_pin(pin):
    return DOMAIN + json.dumps(
        pin, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("ascii")


class FourLocalWitnessIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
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
        self.journals = {
            witness_id: SQLiteWitnessJournalV2(
                os.path.join(self.temp.name, f"{witness_id}.sqlite3"),
                witness_id=witness_id,
                private_key=key,
                expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            )
            for witness_id, key in self.private_keys.items()
        }

    def pin(self, sequence, marker):
        return {
            "chain_id": CHAIN_ID,
            "genesis_hash": GENESIS,
            "sequence": sequence,
            "record_hash": hashlib.sha256(marker.encode("ascii")).hexdigest(),
        }

    def append_to(self, witness_ids, pin):
        receipts = {}
        for witness_id in witness_ids:
            journal = self.journals[witness_id]
            if pin["sequence"] == 0:
                expected_sequence = None
                expected_hash = None
            else:
                anchor = journal.current_anchor()
                expected_sequence = anchor["journal_sequence"]
                expected_hash = anchor["entry_hash"]
            receipts[witness_id] = journal.append_pin(
                pin,
                expected_journal_sequence=expected_sequence,
                expected_entry_hash=expected_hash,
            )
        return receipts

    def quorum_signatures(self, witness_ids, pin):
        message = canonical_pin(pin)
        return [
            {
                "witness_id": witness_id,
                "signature": self.private_keys[witness_id].sign(message).hex(),
            }
            for witness_id in witness_ids
        ]

    def verify(self, pin, signatures):
        return verify_witness_quorum_v2(
            pin, signatures, self.public_keys,
            expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        )

    def test_four_witnesses_use_distinct_databases_and_keys(self):
        pin = self.pin(0, "common-checkpoint")
        receipts = self.append_to(list(self.journals), pin)
        self.assertEqual(len(receipts), 4)
        self.assertEqual(
            len({receipt["entry_hash"] for receipt in receipts.values()}), 4
        )
        self.assertEqual(
            len({self.public_keys[witness_id] for witness_id in self.public_keys}), 4
        )
        self.assertEqual(
            len({self.journals[witness_id].db_path for witness_id in self.journals}), 4
        )
        for receipt in receipts.values():
            self.assertFalse(receipt["rollback_resistant"])
            self.assertFalse(receipt["finalized"])

    def test_three_of_four_accept_when_one_witness_is_unavailable(self):
        pin = self.pin(0, "common-checkpoint")
        self.append_to(list(self.journals), pin)
        signatures = self.quorum_signatures(
            ["witness-0", "witness-1", "witness-2"], pin
        )
        result = self.verify(pin, signatures)
        self.assertTrue(result["quorum_verified"])
        self.assertEqual(result["signature_count"], 3)
        self.assertFalse(result["witness_state_independence_established"])
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])

    def test_two_of_four_is_not_a_quorum(self):
        pin = self.pin(0, "common-checkpoint")
        signatures = self.quorum_signatures(["witness-0", "witness-1"], pin)
        with self.assertRaisesRegex(V2WitnessQuorumError, "At least three"):
            self.verify(pin, signatures)

    def test_two_against_two_conflicting_pins_both_fail_closed(self):
        pin_a = self.pin(0, "checkpoint-A")
        pin_b = self.pin(0, "checkpoint-B")
        signatures_a = self.quorum_signatures(
            ["witness-0", "witness-1"], pin_a
        )
        signatures_b = self.quorum_signatures(
            ["witness-2", "witness-3"], pin_b
        )
        with self.assertRaisesRegex(V2WitnessQuorumError, "At least three"):
            self.verify(pin_a, signatures_a)
        with self.assertRaisesRegex(V2WitnessQuorumError, "At least three"):
            self.verify(pin_b, signatures_b)

    def test_witnesses_reject_a_different_successor_from_their_own_head(self):
        first_pin = self.pin(0, "common-checkpoint")
        self.append_to(list(self.journals), first_pin)
        anchor = self.journals["witness-0"].current_anchor()
        with self.assertRaises(Exception):
            self.journals["witness-0"].append_pin(
                self.pin(1, "wrong-successor"),
                expected_journal_sequence=anchor["journal_sequence"] - 1,
                expected_entry_hash="f" * 64,
            )
        self.assertEqual(
            self.journals["witness-0"].current_anchor()["pin_sequence"], 0
        )


if __name__ == "__main__":
    unittest.main()
