import tempfile
import unittest
from pathlib import Path

from ecdsa import NIST256p, SigningKey

from mg_chain_consensus_votes import (
    PhaseVoteError, PhaseVoteJournal, verify_phase_vote,
)


class PhaseVoteJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "votes.sqlite")
        self.key = SigningKey.generate(curve=NIST256p)
        self.public_der = self.key.get_verifying_key().to_der()
        self.a = "a" * 64
        self.b = "b" * 64
        self.parent = "c" * 64

    def tearDown(self):
        self.temp.cleanup()

    def journal(self):
        return PhaseVoteJournal(self.path)

    def test_phase_is_signed_and_verified(self):
        vote = self.journal().sign_once(
            self.key, height=1, round_number=0, phase="PREVOTE",
            block_hash=self.a, parent_hash=self.parent,
        )
        self.assertTrue(verify_phase_vote(vote, self.public_der)["valid"])
        altered = dict(vote, phase="PRECOMMIT")
        with self.assertRaises(PhaseVoteError):
            verify_phase_vote(altered, self.public_der)

    def test_same_slot_is_idempotent_after_restart(self):
        first = self.journal().sign_once(
            self.key, height=2, round_number=0, phase="PREVOTE",
            block_hash=self.a, parent_hash=self.parent,
        )
        second = PhaseVoteJournal(self.path).sign_once(
            self.key, height=2, round_number=0, phase="PREVOTE",
            block_hash=self.a, parent_hash=self.parent,
        )
        self.assertEqual(first, second)

    def test_conflicting_vote_in_same_slot_is_refused(self):
        journal = self.journal()
        journal.sign_once(self.key, height=3, round_number=0,
                          phase="PREVOTE", block_hash=self.a,
                          parent_hash=self.parent)
        with self.assertRaisesRegex(PhaseVoteError, "Conflicting vote"):
            journal.sign_once(self.key, height=3, round_number=0,
                              phase="PREVOTE", block_hash=self.b,
                              parent_hash=self.parent)

    def test_conflicting_precommit_across_rounds_is_refused(self):
        journal = self.journal()
        journal.sign_once(self.key, height=4, round_number=0,
                          phase="PRECOMMIT", block_hash=self.a,
                          parent_hash=self.parent)
        with self.assertRaisesRegex(PhaseVoteError, "Conflicting PRECOMMIT"):
            journal.sign_once(self.key, height=4, round_number=1,
                              phase="PRECOMMIT", block_hash=self.b,
                              parent_hash=self.parent)

    def test_prevotes_and_precommits_are_separate_slots(self):
        journal = self.journal()
        prevote = journal.sign_once(
            self.key, height=5, round_number=0, phase="PREVOTE",
            block_hash=self.a, parent_hash=self.parent)
        precommit = journal.sign_once(
            self.key, height=5, round_number=0, phase="PRECOMMIT",
            block_hash=self.a, parent_hash=self.parent)
        self.assertNotEqual(prevote["phase"], precommit["phase"])
        self.assertTrue(verify_phase_vote(precommit, self.public_der)["valid"])

    def test_rejects_invalid_phase_and_boolean_height(self):
        with self.assertRaises(PhaseVoteError):
            self.journal().sign_once(
                self.key, height=True, round_number=0, phase="PREVOTE",
                block_hash=self.a, parent_hash=self.parent)
        with self.assertRaises(PhaseVoteError):
            self.journal().sign_once(
                self.key, height=1, round_number=0, phase="COMMIT",
                block_hash=self.a, parent_hash=self.parent)


if __name__ == "__main__":
    unittest.main()
