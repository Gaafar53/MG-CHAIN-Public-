import contextlib
import sqlite3
import os
import tempfile
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import (
    create_vote_v3, validator_id_v3, validator_set_hash_v3,
)
from mg_chain_validator_transition_v3 import (
    build_validator_set_transition_v3, sign_validator_set_transition_v3,
)
from mg_chain_validator_transition_journal_v3 import V3ValidatorTransitionJournal
from mg_chain_genesis_v3 import build_genesis_manifest_v3
from mg_chain_block_v3 import build_block_v3
from mg_chain_v3_execution import build_transfer_v3
from mg_chain_v3_commit_store import V3CommitStoreError, V3SQLiteCommitStore


class V3SQLiteCommitStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp.name, "chain.sqlite3")
        self.journal = V3ValidatorTransitionJournal(
            os.path.join(self.temp.name, "transitions.sqlite3"))
        self.old_keys = [SigningKey.from_secret_exponent(i + 10, curve=NIST256p)
                         for i in range(1, 5)]
        self.new_keys = [SigningKey.from_secret_exponent(i + 30, curve=NIST256p)
                         for i in range(1, 5)]
        self.old = self.key_map(self.old_keys)
        self.new = self.key_map(self.new_keys)
        self.anchor = {
            "trusted_initial_epoch": 0,
            "trusted_initial_validator_public_keys": self.old,
            "expected_initial_validator_set_hash": validator_set_hash_v3(0, self.old),
        }
        transition = build_validator_set_transition_v3(
            self.old, self.new, current_epoch=0, activation_height=1)
        signatures = [sign_validator_set_transition_v3(
            key, transition, self.old) for key in self.old_keys[:3]]
        self.journal.append_transition(transition, signatures, **self.anchor)
        self.history_pin = self.journal.verify_history(
            **self.anchor)["history_head_hash"]

        self.manifest = build_genesis_manifest_v3(
            total_supply="1000",
            allocations={"mg3-test-alice": "900", "mg3-test-bob": "100"},
            validator_public_keys=self.old)
        self.store = V3SQLiteCommitStore(self.db_path)
        self.store.initialize_genesis(self.manifest)
        self.parent_hash = self.store.read_head()["block_hash"]
        tx = build_transfer_v3(sender="mg3-test-alice",
                               recipient="mg3-test-bob", amount="25", nonce="1")
        self.block = build_block_v3(
            parent_state=self.store.read_head()["state"], height=1, round_number=0,
            parent_hash=self.parent_hash, proposer_id="mgp1-" + "1" * 64,
            transactions=[tx])["block"]

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def key_map(keys):
        return {validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der() for key in keys}

    def votes(self, phase):
        return [create_vote_v3(
            key, self.new, validator_set_epoch=1, height=1, round_number=0,
            phase=phase, block_hash=self.block["block_hash"],
            parent_hash=self.parent_hash) for key in self.new_keys[:3]]

    def commit(self, precommits=None):
        return self.store.commit_candidate(
            self.block, transition_journal=self.journal,
            prevote_votes=self.votes("PREVOTE"),
            precommit_votes=self.votes("PRECOMMIT") if precommits is None else precommits,
            **self.anchor, expected_history_head_hash=self.history_pin)

    def test_verified_candidate_is_atomically_persisted_and_reopens(self):
        result = self.commit()
        self.assertTrue(result["local_committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["public_network"])
        self.assertFalse(result["rollback_resistant"])
        reopened = V3SQLiteCommitStore(self.db_path)
        head = reopened.read_head()
        self.assertEqual(head["height"], 1)
        self.assertEqual(head["block_hash"], self.block["block_hash"])
        self.assertEqual(head["state"]["accounts"]["mg3-test-alice"]["balance"], "875")
        self.assertEqual(reopened.get_block(1), self.block)


    def test_late_database_failure_rolls_back_block_and_head(self):
        with contextlib.closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("""
                CREATE TRIGGER fail_v3_head_update
                BEFORE UPDATE ON v3_head
                WHEN NEW.height = 1
                BEGIN
                    SELECT RAISE(ABORT, 'injected failure');
                END
            """)

        with self.assertRaises(sqlite3.IntegrityError):
            self.commit()

        head = self.store.read_head()
        self.assertEqual(head["height"], 0)
        self.assertEqual(head["block_hash"], self.parent_hash)
        self.assertIsNone(self.store.get_block(1))

    def test_rejects_replay_after_tip_advanced(self):
        self.commit()
        with self.assertRaises(V3CommitStoreError):
            self.commit()

    def test_invalid_quorum_does_not_change_persisted_tip(self):
        wrong = [create_vote_v3(
            key, self.new, validator_set_epoch=1, height=1, round_number=0,
            phase="PRECOMMIT", block_hash="c" * 64,
            parent_hash=self.parent_hash) for key in self.new_keys[:3]]
        before = self.store.read_head()
        with self.assertRaises(V3CommitStoreError):
            self.commit(precommits=wrong)
        after = self.store.read_head()
        self.assertEqual(after["height"], before["height"])
        self.assertEqual(after["block_hash"], before["block_hash"])

    def test_rejects_transition_anchor_from_another_genesis_validator_set(self):
        wrong_keys = [SigningKey.from_secret_exponent(i + 50, curve=NIST256p)
                      for i in range(1, 5)]
        wrong_set = self.key_map(wrong_keys)
        wrong_anchor = {
            "trusted_initial_epoch": 0,
            "trusted_initial_validator_public_keys": wrong_set,
            "expected_initial_validator_set_hash": validator_set_hash_v3(0, wrong_set),
        }
        wrong_journal = V3ValidatorTransitionJournal(
            os.path.join(self.temp.name, "wrong-set-transitions.sqlite3"))
        wrong_transition = build_validator_set_transition_v3(
            wrong_set, self.new, current_epoch=0, activation_height=1)
        wrong_signatures = [sign_validator_set_transition_v3(
            key, wrong_transition, wrong_set) for key in wrong_keys[:3]]
        wrong_journal.append_transition(
            wrong_transition, wrong_signatures, **wrong_anchor)
        wrong_history_pin = wrong_journal.verify_history(
            **wrong_anchor)["history_head_hash"]
        wrong_votes = [create_vote_v3(
            key, self.new, validator_set_epoch=1, height=1, round_number=0,
            phase=phase, block_hash=self.block["block_hash"],
            parent_hash=self.parent_hash)
            for phase in ("PREVOTE", "PRECOMMIT")
            for key in self.new_keys[:3]]

        before = self.store.read_head()
        with self.assertRaises(V3CommitStoreError):
            self.store.commit_candidate(
                self.block, transition_journal=wrong_journal,
                prevote_votes=wrong_votes[:3], precommit_votes=wrong_votes[3:],
                **wrong_anchor, expected_history_head_hash=wrong_history_pin)
        after = self.store.read_head()
        self.assertEqual(after["height"], before["height"])
        self.assertEqual(after["block_hash"], before["block_hash"])

    def test_rejects_transition_anchor_with_wrong_genesis_epoch(self):
        wrong_epoch_anchor = {
            "trusted_initial_epoch": 1,
            "trusted_initial_validator_public_keys": self.old,
            "expected_initial_validator_set_hash": validator_set_hash_v3(1, self.old),
        }
        wrong_journal = V3ValidatorTransitionJournal(
            os.path.join(self.temp.name, "wrong-epoch-transitions.sqlite3"))
        wrong_transition = build_validator_set_transition_v3(
            self.old, self.new, current_epoch=1, activation_height=1)
        wrong_signatures = [sign_validator_set_transition_v3(
            key, wrong_transition, self.old) for key in self.old_keys[:3]]
        wrong_journal.append_transition(
            wrong_transition, wrong_signatures, **wrong_epoch_anchor)
        wrong_history_pin = wrong_journal.verify_history(
            **wrong_epoch_anchor)["history_head_hash"]
        wrong_votes = [create_vote_v3(
            key, self.new, validator_set_epoch=2, height=1, round_number=0,
            phase=phase, block_hash=self.block["block_hash"],
            parent_hash=self.parent_hash)
            for phase in ("PREVOTE", "PRECOMMIT")
            for key in self.new_keys[:3]]

        before = self.store.read_head()
        with self.assertRaises(V3CommitStoreError):
            self.store.commit_candidate(
                self.block, transition_journal=wrong_journal,
                prevote_votes=wrong_votes[:3], precommit_votes=wrong_votes[3:],
                **wrong_epoch_anchor, expected_history_head_hash=wrong_history_pin)
        after = self.store.read_head()
        self.assertEqual(after["height"], before["height"])
        self.assertEqual(after["block_hash"], before["block_hash"])

    def test_genesis_initialization_is_idempotent_but_pinned(self):
        again = self.store.initialize_genesis(self.manifest)
        self.assertEqual(again["height"], 0)
        changed = dict(self.manifest)
        changed["total_supply"] = "1001"
        with self.assertRaises(V3CommitStoreError):
            self.store.initialize_genesis(changed)


if __name__ == "__main__":
    unittest.main()
