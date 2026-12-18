import hashlib
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_consensus import ValidatorSet
from mg_chain_consensus_votes import PhaseVoteJournal
from mg_chain_locking import LockStateStore
from mg_chain_received_votes import ReceivedVoteStore
from mg_chain_vote_coordinator import VoteCoordinator, VoteCoordinatorError


class VoteCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + hashlib.sha256(key.get_verifying_key().to_der()).hexdigest():
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.validator_set = ValidatorSet(public)
        self.height = 88
        self.block_hash = "a" * 64
        self.parent_hash = "b" * 64
        self.prevotes = []
        for index, key in enumerate(self.keys[:3]):
            journal = PhaseVoteJournal(str(self.root / f"pv-{index}.sqlite"))
            self.prevotes.append(journal.sign_once(
                key, height=self.height, round_number=0, phase="PREVOTE",
                block_hash=self.block_hash, parent_hash=self.parent_hash,
            ))

    def tearDown(self):
        self.temp.cleanup()

    def coordinator(self, name):
        store = ReceivedVoteStore(str(self.root / f"{name}-received.sqlite"), self.validator_set)
        journal = PhaseVoteJournal(str(self.root / f"{name}-local-votes.sqlite"))
        locks = LockStateStore(str(self.root / f"{name}-locks.sqlite"), self.validator_set)
        return VoteCoordinator(
            received_vote_store=store, local_journal=journal, lock_store=locks)

    def test_persisted_prevote_quorum_enables_local_precommit_and_certificate(self):
        coordinators = [self.coordinator(f"node-{i}") for i in range(3)]
        for coordinator in coordinators:
            for vote in self.prevotes:
                coordinator.add_vote(vote)

        precommits = []
        for index, coordinator in enumerate(coordinators):
            result = coordinator.make_local_precommit(
                self.keys[index], height=self.height, round_number=0,
                block_hash=self.block_hash, parent_hash=self.parent_hash,
            )
            self.assertTrue(result["lock"]["locked"])
            self.assertFalse(result["finalized"])
            precommits.append(result["precommit"])

        receiver = coordinators[0]
        for vote in precommits:
            result = receiver.add_vote(vote)
        self.assertTrue(result["quorum_reached"])
        certificate = receiver.get_precommit_certificate(
            height=self.height, round_number=0,
            block_hash=self.block_hash, parent_hash=self.parent_hash,
        )
        self.assertTrue(certificate["valid"])
        self.assertEqual(certificate["precommit_count"], 3)
        self.assertFalse(certificate["finalized"])

    def test_local_precommit_refused_without_persisted_quorum(self):
        coordinator = self.coordinator("insufficient")
        coordinator.add_vote(self.prevotes[0])
        with self.assertRaisesRegex(VoteCoordinatorError, "quorum"):
            coordinator.make_local_precommit(
                self.keys[0], height=self.height, round_number=0,
                block_hash=self.block_hash, parent_hash=self.parent_hash,
            )

    def test_exact_vote_retransmission_does_not_increase_quorum_count(self):
        coordinator = self.coordinator("duplicate")
        first = coordinator.add_vote(self.prevotes[0])
        second = coordinator.add_vote(self.prevotes[0])
        self.assertEqual(first["vote_count"], 1)
        self.assertEqual(second["vote_count"], 1)
        self.assertTrue(second["duplicate"])
        self.assertFalse(second["quorum_reached"])


if __name__ == "__main__":
    unittest.main()
