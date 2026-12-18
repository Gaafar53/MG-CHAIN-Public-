import tempfile
import unittest
from pathlib import Path

from ecdsa import NIST256p, SigningKey

from mg_chain_consensus_votes_v2 import (
    V2PrevoteJournal, V2VoteError, validator_id_v2, verify_v2_vote,
)


class V2PrevoteJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.keys = [SigningKey.from_secret_exponent(i, curve=NIST256p) for i in range(1, 5)]
        self.public = {
            validator_id_v2(key.get_verifying_key().to_der()): key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.path = str(Path(self.temp.name) / "v2-votes.sqlite")
        self.journal = V2PrevoteJournal(self.path, self.public)
        self.block = "a" * 64
        self.parent = "b" * 64

    def tearDown(self):
        self.temp.cleanup()

    def test_signs_and_verifies_protocol_v2_prevote(self):
        vote = self.journal.sign_prevote_once(
            self.keys[0], height=1, round_number=0,
            block_hash=self.block, parent_hash=self.parent,
        )
        self.assertEqual(vote["protocol_version"], 2)
        self.assertTrue(verify_v2_vote(vote, self.public[vote["validator_id"]]))

    def test_exact_retry_returns_persisted_vote_after_restart(self):
        first = self.journal.sign_prevote_once(
            self.keys[0], height=3, round_number=2,
            block_hash=self.block, parent_hash=self.parent,
        )
        restored = V2PrevoteJournal(self.path, self.public)
        second = restored.sign_prevote_once(
            self.keys[0], height=3, round_number=2,
            block_hash=self.block, parent_hash=self.parent,
        )
        self.assertEqual(first, second)

    def test_conflicting_vote_in_same_slot_is_refused(self):
        self.journal.sign_prevote_once(
            self.keys[0], height=4, round_number=1,
            block_hash=self.block, parent_hash=self.parent,
        )
        with self.assertRaisesRegex(V2VoteError, "Conflicting"):
            self.journal.sign_prevote_once(
                self.keys[0], height=4, round_number=1,
                block_hash="c" * 64, parent_hash=self.parent,
            )

    def test_v1_or_mutated_protocol_vote_is_rejected(self):
        vote = self.journal.sign_prevote_once(
            self.keys[0], height=5, round_number=0,
            block_hash=self.block, parent_hash=self.parent,
        )
        vote["protocol_version"] = 1
        with self.assertRaises(V2VoteError):
            verify_v2_vote(vote, self.public[vote["validator_id"]])

    def test_precommit_signing_is_disabled(self):
        with self.assertRaisesRegex(V2VoteError, "disabled"):
            self.journal.sign_precommit()


if __name__ == "__main__":
    unittest.main()
