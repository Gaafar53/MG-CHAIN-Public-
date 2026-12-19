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
            "trusted_initial_epoch": 3,
            "trusted_initial_validator_public_keys": self.old,
            "expected_initial_validator_set_hash": validator_set_hash_v3(3, self.old),
        }
        transition = build_validator_set_transition_v3(
            self.old, self.new, current_epoch=3, activation_height=1)
        signatures = [sign_validator_set_transition_v3(
            key, transition, self.old) for key in self.old_keys[:3]]
        self.journal.append_transition(transition, signatures, **self.anchor)
        self.history_pin = self.journal.verify_history(
            **self.anchor)["history_head_hash"]

        genesis_keys = {}
        for i in range(1, 5):
            key = SigningKey.from_secret_exponent(i, curve=NIST256p)
            der = key.get_verifying_key().to_der()
            genesis_keys[validator_id_v3(der)] = der
        self.manifest = build_genesis_manifest_v3(
            total_supply="1000",
            allocations={"mg3-test-alice": "900", "mg3-test-bob": "100"},
            validator_public_keys=genesis_keys)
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
            key, self.new, validator_set_epoch=4, height=1, round_number=0,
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

    def test_rejects_replay_after_tip_advanced(self):
        self.commit()
        with self.assertRaises(V3CommitStoreError):
            self.commit()

    def test_invalid_quorum_does_not_change_persisted_tip(self):
        wrong = [create_vote_v3(
            key, self.new, validator_set_epoch=4, height=1, round_number=0,
            phase="PRECOMMIT", block_hash="c" * 64,
            parent_hash=self.parent_hash) for key in self.new_keys[:3]]
        before = self.store.read_head()
        with self.assertRaises(V3CommitStoreError):
            self.commit(precommits=wrong)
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
