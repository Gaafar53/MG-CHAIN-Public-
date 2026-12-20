import contextlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_block import _block_hash_fields
from mg_chain_certificate import sign_vote, validator_id
from mg_chain_peer_sync_store import PeerSyncJournal, PeerSyncJournalError


class PeerSyncJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "peer-sync.sqlite")
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.validators = {
            validator_id(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.proposer = next(iter(self.validators))
        self.parent = "b" * 64
        self.state = {
            "accounts": {
                "mg1-alice": {"balance": 1000, "nonce": 0},
                "mg1-bob": {"balance": 250, "nonce": 0},
            },
            "total_supply": 1250,
        }
        self.entry = self.make_entry(1, self.parent)
        self.journal = PeerSyncJournal(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def make_entry(self, height, parent):
        block = {
            "network": "MG-CHAIN", "chain_id": 7737005, "height": height,
            "parent_hash": parent, "proposer_id": self.proposer,
            "transactions": [],
        }
        block["block_hash"] = _block_hash_fields(block)
        votes = [
            sign_vote(key, height=height, round_number=0,
                      block_hash=block["block_hash"], parent_hash=parent)
            for key in self.keys[:3]
        ]
        return {"block": block, "votes": votes, "round": 0}

    def test_persists_atomically_and_reverifies_after_reopen(self):
        saved = self.journal.save_verified_batch(
            [self.entry], self.validators, self.state,
            start_height=1, start_parent_hash=self.parent,
        )
        self.assertTrue(saved["stored"])
        self.assertFalse(saved["committed"])
        self.assertFalse(saved["finalized"])
        reopened = PeerSyncJournal(self.path)
        recovered = reopened.reverify_batch(
            saved["batch_id"], self.validators, self.state,
            expected_parent_hash=self.parent,
        )
        self.assertTrue(recovered["valid"])
        self.assertTrue(recovered["reverified_after_restart"])
        self.assertEqual(recovered["last_block_hash"], self.entry["block"]["block_hash"])
        self.assertFalse(recovered["canonical_chain_changed"])
        self.assertTrue(reopened.integrity_check()["ok"])

    def test_identical_replay_is_idempotent(self):
        first = self.journal.save_verified_batch(
            [self.entry], self.validators, self.state,
            start_height=1, start_parent_hash=self.parent,
        )
        second = self.journal.save_verified_batch(
            [self.entry], self.validators, self.state,
            start_height=1, start_parent_hash=self.parent,
        )
        self.assertEqual(first["batch_id"], second["batch_id"])
        self.assertTrue(second["idempotent_replay"])
        self.assertEqual(len(self.journal.list_batches()), 1)

    def test_rejects_insufficient_quorum_before_persisting(self):
        invalid = dict(self.entry)
        invalid["votes"] = self.entry["votes"][:2]
        with self.assertRaises(PeerSyncJournalError):
            self.journal.save_verified_batch(
                [invalid], self.validators, self.state,
                start_height=1, start_parent_hash=self.parent,
            )
        self.assertEqual(self.journal.list_batches(), [])

    def test_recovery_rejects_wrong_trusted_parent(self):
        saved = self.journal.save_verified_batch(
            [self.entry], self.validators, self.state,
            start_height=1, start_parent_hash=self.parent,
        )
        with self.assertRaises(PeerSyncJournalError):
            self.journal.reverify_batch(
                saved["batch_id"], self.validators, self.state,
                expected_parent_hash="c" * 64,
            )

    def test_stored_tampering_is_detected(self):
        saved = self.journal.save_verified_batch(
            [self.entry], self.validators, self.state,
            start_height=1, start_parent_hash=self.parent,
        )
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE peer_sync_batches SET verified_state_json=? WHERE batch_id=?",
                (b'{"tampered":true}', saved["batch_id"]),
            )
        with self.assertRaises(PeerSyncJournalError):
            self.journal.reverify_batch(
                saved["batch_id"], self.validators, self.state,
                expected_parent_hash=self.parent,
            )


if __name__ == "__main__":
    unittest.main()
