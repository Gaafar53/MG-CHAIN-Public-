import contextlib
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_block import _block_hash_fields
from mg_chain_certificate import sign_vote, validator_id
from mg_chain_pipeline import validate_and_stage_block
from mg_chain_store import CandidateStore, CandidateStoreError


class CandidateStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "candidates.sqlite3")
        self.store = CandidateStore(self.path)
        keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.validators = {
            validator_id(k.get_verifying_key().to_der()): k.get_verifying_key().to_der()
            for k in keys
        }
        self.keys = keys
        self.proposer = next(iter(self.validators))
        self.parent = "c" * 64
        self.state = {
            "accounts": {
                "mg1-alice": {"balance": 900, "nonce": 0},
                "mg1-bob": {"balance": 100, "nonce": 0},
            },
            "total_supply": 1000,
        }
        self.block = {
            "network": "MG-CHAIN", "chain_id": 7737005, "height": 1,
            "parent_hash": self.parent, "proposer_id": self.proposer,
            "transactions": [],
        }
        self.block["block_hash"] = _block_hash_fields(self.block)
        self.votes = [
            sign_vote(k, height=1, round_number=0,
                      block_hash=self.block["block_hash"], parent_hash=self.parent)
            for k in keys[:3]
        ]
        self.candidate = validate_and_stage_block(
            self.block, self.votes, self.validators, self.state,
            expected_height=1, expected_parent_hash=self.parent, round_number=0,
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_save_and_recover_candidate_after_store_reopen(self):
        saved = self.store.save_candidate(self.block, self.candidate)
        self.assertTrue(saved["stored"])
        reopened = CandidateStore(self.path)
        recovered = reopened.get_candidate(self.block["block_hash"])
        self.assertEqual(recovered["candidate_state"], self.candidate["candidate_state"])
        self.assertEqual(recovered["state_root"], self.candidate["candidate_state_root"])
        self.assertFalse(recovered["committed"])
        self.assertFalse(recovered["finalized"])

    def test_duplicate_candidate_rejected(self):
        self.store.save_candidate(self.block, self.candidate)
        with self.assertRaisesRegex(CandidateStoreError, "already exists"):
            self.store.save_candidate(self.block, self.candidate)

    def test_invalid_status_flags_rejected(self):
        bad = dict(self.candidate, finalized=True)
        with self.assertRaises(CandidateStoreError):
            self.store.save_candidate(self.block, bad)

    def test_wrong_state_root_rejected(self):
        bad = dict(self.candidate, candidate_state_root="0" * 64)
        with self.assertRaisesRegex(CandidateStoreError, "metadata"):
            self.store.save_candidate(self.block, bad)

    def test_state_tampering_detected_on_recovery(self):
        self.store.save_candidate(self.block, self.candidate)
        import sqlite3
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE candidates SET state_json = ? WHERE block_hash = ?",
                (b'{"accounts":{},"total_supply":0}', self.block["block_hash"]),
            )
        with self.assertRaisesRegex(CandidateStoreError, "recovery"):
            self.store.get_candidate(self.block["block_hash"])

    def test_integrity_check_and_listing(self):
        self.store.save_candidate(self.block, self.candidate)
        self.assertTrue(self.store.integrity_check()["ok"])
        self.assertEqual(len(self.store.list_candidates()), 1)


    def test_recovered_candidate_revalidates_signatures_and_state(self):
        self.store.save_candidate(self.block, self.candidate)
        result = self.store.verify_recovered_candidate(
            self.block["block_hash"], self.validators, self.state,
            expected_parent_hash=self.parent, round_number=0,
        )
        self.assertTrue(result["valid"])
        self.assertTrue(result["signature_quorum_verified"])
        self.assertTrue(result["state_reexecution_verified"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])

    def test_recovery_rejects_wrong_parent_state(self):
        self.store.save_candidate(self.block, self.candidate)
        wrong_parent = {
            "accounts": {
                "mg1-alice": {"balance": 800, "nonce": 0},
                "mg1-bob": {"balance": 200, "nonce": 0},
            },
            "total_supply": 1000,
        }
        with self.assertRaisesRegex(CandidateStoreError, "re-executed"):
            self.store.verify_recovered_candidate(
                self.block["block_hash"], self.validators, wrong_parent,
                expected_parent_hash=self.parent, round_number=0,
            )

    def test_recovery_rejects_wrong_parent_hash(self):
        self.store.save_candidate(self.block, self.candidate)
        with self.assertRaisesRegex(CandidateStoreError, "revalidation"):
            self.store.verify_recovered_candidate(
                self.block["block_hash"], self.validators, self.state,
                expected_parent_hash="d" * 64, round_number=0,
            )


if __name__ == "__main__":
    unittest.main()
