import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_consensus import ValidatorSet
from mg_chain_consensus_votes import PhaseVoteJournal
from mg_chain_received_votes import ReceivedVoteError, ReceivedVoteStore


class ReceivedVoteStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + hashlib.sha256(key.get_verifying_key().to_der()).hexdigest():
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.validator_set = ValidatorSet(public)
        self.path = str(Path(self.temp.name) / "received.sqlite")
        self.height = 41
        self.block_hash = "a" * 64
        self.parent_hash = "b" * 64

    def tearDown(self):
        self.temp.cleanup()

    def make_vote(self, key, *, block_hash=None, round_number=0):
        index = self.keys.index(key)
        journal = PhaseVoteJournal(
            str(Path(self.temp.name) / f"signer-{index}-{block_hash or self.block_hash}-{round_number}.sqlite"))
        return journal.sign_once(
            key, height=self.height, round_number=round_number,
            phase="PREVOTE", block_hash=block_hash or self.block_hash,
            parent_hash=self.parent_hash,
        )

    def test_verified_votes_persist_across_restart_and_return_by_target(self):
        store = ReceivedVoteStore(self.path, self.validator_set)
        votes = [self.make_vote(key) for key in self.keys[:3]]
        for vote in votes:
            result = store.add_vote(vote, authenticated_peer_id="mgp1-" + "f" * 64)
            self.assertTrue(result["accepted"])
            self.assertFalse(result["duplicate"])

        reopened = ReceivedVoteStore(self.path, self.validator_set)
        recovered = reopened.get_votes(
            height=self.height, round_number=0, phase="PREVOTE",
            block_hash=self.block_hash, parent_hash=self.parent_hash,
        )
        self.assertEqual(
            {vote["validator_id"] for vote in recovered},
            {vote["validator_id"] for vote in votes},
        )

    def test_exact_retransmission_is_idempotent(self):
        vote = self.make_vote(self.keys[0])
        store = ReceivedVoteStore(self.path, self.validator_set)
        self.assertFalse(store.add_vote(vote)["duplicate"])
        self.assertTrue(store.add_vote(vote)["duplicate"])
        self.assertEqual(len(store.get_votes(
            height=self.height, round_number=0, phase="PREVOTE",
            block_hash=self.block_hash, parent_hash=self.parent_hash)), 1)

    def test_conflicting_signed_vote_in_same_slot_is_rejected(self):
        store = ReceivedVoteStore(self.path, self.validator_set)
        first = self.make_vote(self.keys[0], block_hash=self.block_hash)
        other_hash = "c" * 64
        conflicting = self.make_vote(self.keys[0], block_hash=other_hash)
        store.add_vote(first)
        with self.assertRaisesRegex(ReceivedVoteError, "Conflicting vote"):
            store.add_vote(conflicting)

    def test_unconfigured_signer_is_rejected(self):
        stranger = SigningKey.generate(curve=NIST256p)
        journal = PhaseVoteJournal(str(Path(self.temp.name) / "stranger.sqlite"))
        vote = journal.sign_once(
            stranger, height=self.height, round_number=0, phase="PREVOTE",
            block_hash=self.block_hash, parent_hash=self.parent_hash,
        )
        with self.assertRaisesRegex(ReceivedVoteError, "configured validator set"):
            ReceivedVoteStore(self.path, self.validator_set).add_vote(vote)

    def test_tampered_vote_is_rejected(self):
        vote = self.make_vote(self.keys[0])
        vote["block_hash"] = "d" * 64
        with self.assertRaises(ReceivedVoteError):
            ReceivedVoteStore(self.path, self.validator_set).add_vote(vote)

    def test_different_rounds_and_phases_are_separate_slots(self):
        store = ReceivedVoteStore(self.path, self.validator_set)
        first = self.make_vote(self.keys[0], round_number=0)
        second = self.make_vote(self.keys[0], round_number=1)
        store.add_vote(first)
        store.add_vote(second)
        self.assertEqual(len(store.get_votes(
            height=self.height, round_number=0, phase="PREVOTE",
            block_hash=self.block_hash, parent_hash=self.parent_hash)), 1)
        self.assertEqual(len(store.get_votes(
            height=self.height, round_number=1, phase="PREVOTE",
            block_hash=self.block_hash, parent_hash=self.parent_hash)), 1)

    def test_in_memory_database_is_refused(self):
        with self.assertRaisesRegex(ReceivedVoteError, "durable"):
            ReceivedVoteStore(":memory:", self.validator_set)


if __name__ == "__main__":
    unittest.main()
