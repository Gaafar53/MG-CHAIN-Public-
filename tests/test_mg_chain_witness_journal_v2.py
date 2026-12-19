import os
import sqlite3
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mg_chain_witness_journal_v2 import (
    SQLiteWitnessJournalV2,
    V2WitnessJournalError,
)


CHAIN_ID = 7737005
GENESIS = "a" * 64


def make_pin(sequence, record_hash):
    return {
        "chain_id": CHAIN_ID,
        "genesis_hash": GENESIS,
        "sequence": sequence,
        "record_hash": record_hash,
    }


class SQLiteWitnessJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db_path = os.path.join(self.temp.name, "witness.sqlite3")
        self.key = Ed25519PrivateKey.generate()
        self.journal = self.make_journal(self.db_path)

    def make_journal(self, path):
        return SQLiteWitnessJournalV2(
            path,
            witness_id="witness-alpha",
            private_key=self.key,
            expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        )

    def bootstrap(self):
        receipt = self.journal.append_pin(
            make_pin(0, "b" * 64),
            expected_journal_sequence=None,
            expected_entry_hash=None,
        )
        return receipt

    def append_successor(self, journal=None):
        journal = self.journal if journal is None else journal
        anchor = journal.current_anchor()
        return journal.append_pin(
            make_pin(1, "c" * 64),
            expected_journal_sequence=anchor["journal_sequence"],
            expected_entry_hash=anchor["entry_hash"],
        )

    def test_bootstrap_creates_signed_hash_linked_receipt(self):
        receipt = self.bootstrap()
        self.assertEqual(receipt["journal_sequence"], 0)
        self.assertIsNone(receipt["previous_entry_hash"])
        history = self.journal.read_journal_authenticated()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["entry_hash"], receipt["entry_hash"])
        self.assertEqual(history[0]["signature"], receipt["signature"])
        self.assertFalse(receipt["rollback_resistant"])

    def test_successor_requires_exact_next_pin_sequence(self):
        self.bootstrap()
        receipt = self.append_successor()
        self.assertEqual(receipt["journal_sequence"], 1)
        self.assertEqual(receipt["pin_sequence"], 1)
        self.assertEqual(
            receipt["previous_entry_hash"],
            self.journal.read_journal_authenticated()[0]["entry_hash"],
        )

    def test_sequence_gap_is_rejected(self):
        self.bootstrap()
        anchor = self.journal.current_anchor()
        with self.assertRaisesRegex(V2WitnessJournalError, "exactly one sequence"):
            self.journal.append_pin(
                make_pin(2, "d" * 64),
                expected_journal_sequence=anchor["journal_sequence"],
                expected_entry_hash=anchor["entry_hash"],
            )

    def test_stale_compare_and_append_is_rejected(self):
        self.bootstrap()
        anchor = self.journal.current_anchor()
        self.append_successor()
        with self.assertRaisesRegex(V2WitnessJournalError, "compare-and-append conflict"):
            self.journal.append_pin(
                make_pin(1, "c" * 64),
                expected_journal_sequence=anchor["journal_sequence"],
                expected_entry_hash=anchor["entry_hash"],
            )

    def test_two_journal_clients_cannot_both_advance_same_head(self):
        self.bootstrap()
        second_client = self.make_journal(self.db_path)
        anchor = self.journal.current_anchor()
        first = self.journal.append_pin(
            make_pin(1, "c" * 64),
            expected_journal_sequence=anchor["journal_sequence"],
            expected_entry_hash=anchor["entry_hash"],
        )
        self.assertEqual(first["pin_sequence"], 1)
        with self.assertRaisesRegex(V2WitnessJournalError, "compare-and-append conflict"):
            second_client.append_pin(
                make_pin(1, "d" * 64),
                expected_journal_sequence=anchor["journal_sequence"],
                expected_entry_hash=anchor["entry_hash"],
            )
        self.assertEqual(len(self.journal.read_journal_authenticated()), 2)

    def test_external_anchor_matches_current_head(self):
        self.bootstrap()
        anchor = self.journal.current_anchor()
        result = self.journal.verify_against_external_anchor(anchor)
        self.assertTrue(result["external_anchor_matched"])
        self.assertFalse(result["rollback_resistant"])

    def test_restored_older_database_is_rejected_by_newer_external_anchor(self):
        self.bootstrap()
        old_snapshot_path = os.path.join(self.temp.name, "old-snapshot.sqlite3")
        source = sqlite3.connect(self.db_path)
        snapshot = sqlite3.connect(old_snapshot_path)
        try:
            source.backup(snapshot)
        finally:
            snapshot.close()
            source.close()

        self.append_successor()
        newer_external_anchor = self.journal.current_anchor()

        restored = self.make_journal(old_snapshot_path)
        with self.assertRaisesRegex(V2WitnessJournalError, "does not match externally retained anchor"):
            restored.verify_against_external_anchor(newer_external_anchor)

    def test_tampered_entry_signature_is_rejected(self):
        self.bootstrap()
        connection = sqlite3.connect(self.db_path)
        try:
            connection.execute(
                "UPDATE witness_journal_v2 SET signature_hex = ?",
                ("0" * 128,),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(V2WitnessJournalError, "signature verification failed"):
            self.journal.read_journal_authenticated()

    def test_append_refuses_to_extend_a_tampered_journal(self):
        self.bootstrap()
        connection = sqlite3.connect(self.db_path)
        try:
            connection.execute(
                "UPDATE witness_journal_v2 SET signature_hex = ?",
                ("0" * 128,),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(V2WitnessJournalError, "signature verification failed"):
            self.append_successor()

    def test_tampered_entry_hash_is_rejected(self):
        self.bootstrap()
        connection = sqlite3.connect(self.db_path)
        try:
            connection.execute(
                "UPDATE witness_journal_v2 SET entry_hash = ?",
                ("f" * 64,),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(V2WitnessJournalError, "entry hash mismatch"):
            self.journal.read_journal_authenticated()

    def test_external_anchor_schema_is_strict(self):
        self.bootstrap()
        anchor = self.journal.current_anchor()
        anchor["extra"] = True
        with self.assertRaisesRegex(V2WitnessJournalError, "invalid schema"):
            self.journal.verify_against_external_anchor(anchor)

    def test_private_key_is_not_written_to_database(self):
        self.bootstrap()
        with open(self.db_path, "rb") as database_file:
            database_bytes = database_file.read()
        raw_private = self.key.private_bytes_raw()
        self.assertNotIn(raw_private, database_bytes)


if __name__ == "__main__":
    unittest.main()
