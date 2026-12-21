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
from mg_chain_received_votes_v3 import V3ReceivedVoteStore
from mg_chain_v3_commit_store import V3SQLiteCommitStore, V3CommitStoreError
from mg_chain_v3_commit_coordinator import (
    V3CommitCoordinator, V3CommitCoordinatorError,
)


class V3CommitCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = self.temp.name

        self.old_keys = [
            SigningKey.from_secret_exponent(i + 10, curve=NIST256p)
            for i in range(1, 5)
        ]
        self.new_keys = [
            SigningKey.from_secret_exponent(i + 30, curve=NIST256p)
            for i in range(1, 5)
        ]

        self.old = self.key_map(self.old_keys)
        self.new = self.key_map(self.new_keys)

        self.anchor = {
            "trusted_initial_epoch": 0,
            "trusted_initial_validator_public_keys": self.old,
            "expected_initial_validator_set_hash": (
                validator_set_hash_v3(0, self.old)
            ),
        }

        self.journal = V3ValidatorTransitionJournal(
            os.path.join(root, "transitions.sqlite3")
        )

        transition = build_validator_set_transition_v3(
            self.old, self.new, current_epoch=0, activation_height=1
        )
        signatures = [
            sign_validator_set_transition_v3(
                key, transition, self.old
            )
            for key in self.old_keys[:3]
        ]
        self.journal.append_transition(
            transition, signatures, **self.anchor
        )

        self.history_pin = self.journal.verify_history(
            **self.anchor
        )["history_head_hash"]

        manifest = build_genesis_manifest_v3(
            total_supply="1000",
            allocations={
                "mg3-test-alice": "900",
                "mg3-test-bob": "100",
            },
            validator_public_keys=self.old,
        )

        self.commit_store = V3SQLiteCommitStore(
            os.path.join(root, "chain.sqlite3")
        )
        self.commit_store.initialize_genesis(manifest)
        self.parent_hash = self.commit_store.read_head()["block_hash"]

        tx = build_transfer_v3(
            sender="mg3-test-alice",
            recipient="mg3-test-bob",
            amount="25",
            nonce="1",
        )
        self.block = build_block_v3(
            parent_state=self.commit_store.read_head()["state"],
            height=1,
            round_number=0,
            parent_hash=self.parent_hash,
            proposer_id="mgp1-" + "1" * 64,
            transactions=[tx],
        )["block"]

        self.vote_store = V3ReceivedVoteStore(
            os.path.join(root, "received-votes.sqlite3"),
            self.new,
            validator_set_epoch=1,
        )

        self.coordinator = V3CommitCoordinator(
            commit_store=self.commit_store,
            received_vote_store=self.vote_store,
            transition_journal=self.journal,
            **self.anchor,
            expected_history_head_hash=self.history_pin,
        )

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def key_map(keys):
        return {
            validator_id_v3(key.get_verifying_key().to_der()):
            key.get_verifying_key().to_der()
            for key in keys
        }

    def add_votes(self, phase, keys=None, *, block_hash=None):
        keys = self.new_keys if keys is None else keys
        for key in keys:
            vote = create_vote_v3(
                key,
                self.new,
                validator_set_epoch=1,
                height=1,
                round_number=0,
                phase=phase,
                block_hash=(
                    self.block["block_hash"]
                    if block_hash is None else block_hash
                ),
                parent_hash=self.parent_hash,
            )
            self.vote_store.add_vote(vote)

    def add_complete_quorum(self):
        self.add_votes("PREVOTE")
        self.add_votes("PRECOMMIT")

    def test_verified_votes_commit_candidate_locally(self):
        self.add_complete_quorum()

        result = self.coordinator.commit_candidate(self.block)

        self.assertTrue(result["local_committed"])
        self.assertEqual(result["coordinator"], "V3_EXPLICIT_LOCAL_COMMIT")
        self.assertEqual(result["prevote_collected"], 4)
        self.assertEqual(result["precommit_collected"], 4)
        self.assertFalse(result["finalized"])
        self.assertFalse(result["public_network"])

        head = self.commit_store.read_head()
        self.assertEqual(head["height"], 1)
        self.assertEqual(head["block_hash"], self.block["block_hash"])

    def test_insufficient_phase_quorum_does_not_commit(self):
        self.add_votes("PREVOTE", self.new_keys[:2])
        self.add_votes("PRECOMMIT", self.new_keys[:2])

        with self.assertRaises(V3CommitStoreError):
            self.coordinator.commit_candidate(self.block)

        head = self.commit_store.read_head()
        self.assertEqual(head["height"], 0)
        self.assertIsNone(self.commit_store.get_block(1))

    def test_votes_for_another_target_are_not_used(self):
        other_hash = "f" * 64
        self.add_votes("PREVOTE", block_hash=other_hash)
        self.add_votes("PRECOMMIT", block_hash=other_hash)

        with self.assertRaises(V3CommitStoreError):
            self.coordinator.commit_candidate(self.block)

        head = self.commit_store.read_head()
        self.assertEqual(head["height"], 0)
        self.assertIsNone(self.commit_store.get_block(1))

    def test_replay_after_tip_advanced_is_rejected(self):
        self.add_complete_quorum()
        self.coordinator.commit_candidate(self.block)

        with self.assertRaises(V3CommitStoreError):
            self.coordinator.commit_candidate(self.block)

        self.assertEqual(self.commit_store.read_head()["height"], 1)

    def test_invalid_candidate_input_is_rejected(self):
        with self.assertRaises(V3CommitCoordinatorError):
            self.coordinator.commit_candidate(None)


if __name__ == "__main__":
    unittest.main()
