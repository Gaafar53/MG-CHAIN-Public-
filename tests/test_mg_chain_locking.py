import hashlib
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus import ValidatorSet
from mg_chain_consensus_votes import PhaseVoteJournal
from mg_chain_locking import LockStateError, LockStateStore


class LockStateStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + hashlib.sha256(k.get_verifying_key().to_der()).hexdigest():
            k.get_verifying_key().to_der() for k in self.keys
        }
        self.validators = ValidatorSet(public)
        self.parent = "c" * 64
        self.a = "a" * 64
        self.b = "b" * 64
        self.path = str(Path(self.temp.name) / "locks.sqlite")
        self.store = LockStateStore(self.path, self.validators)

    def tearDown(self):
        self.temp.cleanup()

    def proof(self, block, round_number, height=1, keys=None, parent=None):
        keys = keys or self.keys[:3]
        parent = parent or self.parent
        votes = []
        for i, key in enumerate(keys):
            journal = PhaseVoteJournal(
                str(Path(self.temp.name) / f"v-{height}-{round_number}-{block[0]}-{parent[0]}-{i}.sqlite"))
            votes.append(journal.sign_once(
                key, height=height, round_number=round_number, phase="PREVOTE",
                block_hash=block, parent_hash=parent))
        return votes

    def test_quorum_creates_lock_and_restart_restores_it(self):
        state = self.store.apply_prevote_quorum(
            self.proof(self.a, 0), height=1, round_number=0,
            block_hash=self.a, parent_hash=self.parent)
        self.assertTrue(state["locked"])
        restored = LockStateStore(self.path, self.validators).get_lock(1)
        self.assertEqual(restored["block_hash"], self.a)
        self.assertEqual(restored["round"], 0)

    def test_conflicting_target_without_higher_round_is_rejected(self):
        self.store.apply_prevote_quorum(
            self.proof(self.a, 2), height=1, round_number=2,
            block_hash=self.a, parent_hash=self.parent)
        with self.assertRaisesRegex(LockStateError, "strictly higher"):
            self.store.apply_prevote_quorum(
                self.proof(self.b, 2), height=1, round_number=2,
                block_hash=self.b, parent_hash=self.parent)

    def test_same_target_can_advance_to_higher_round(self):
        self.store.apply_prevote_quorum(
            self.proof(self.a, 0), height=1, round_number=0,
            block_hash=self.a, parent_hash=self.parent)
        state = self.store.apply_prevote_quorum(
            self.proof(self.a, 1), height=1, round_number=1,
            block_hash=self.a, parent_hash=self.parent)
        self.assertEqual(state["block_hash"], self.a)
        self.assertEqual(state["round"], 1)

    def test_higher_round_conflicting_target_is_rejected_fail_closed(self):
        self.store.apply_prevote_quorum(
            self.proof(self.a, 0), height=1, round_number=0,
            block_hash=self.a, parent_hash=self.parent)
        with self.assertRaisesRegex(LockStateError, "reviewed safe round-change"):
            self.store.apply_prevote_quorum(
                self.proof(self.b, 1), height=1, round_number=1,
                block_hash=self.b, parent_hash=self.parent)
        state = self.store.get_lock(1)
        self.assertEqual(state["block_hash"], self.a)
        self.assertEqual(state["round"], 0)

    def test_wrong_parent_and_stale_proof_rejected(self):
        self.store.apply_prevote_quorum(
            self.proof(self.a, 2), height=1, round_number=2,
            block_hash=self.a, parent_hash=self.parent)
        with self.assertRaisesRegex(LockStateError, "Parent mismatch"):
            self.store.apply_prevote_quorum(
                self.proof(self.b, 3, parent="d" * 64), height=1,
                round_number=3, block_hash=self.b, parent_hash="d" * 64)
        with self.assertRaisesRegex(LockStateError, "Stale"):
            self.store.apply_prevote_quorum(
                self.proof(self.b, 1), height=1, round_number=1,
                block_hash=self.b, parent_hash=self.parent)

    def test_duplicate_or_insufficient_votes_cannot_form_quorum(self):
        votes = self.proof(self.a, 0)
        with self.assertRaisesRegex(LockStateError, "Duplicate"):
            self.store.apply_prevote_quorum(
                [votes[0], votes[1], votes[0]], height=1, round_number=0,
                block_hash=self.a, parent_hash=self.parent)
        with self.assertRaisesRegex(LockStateError, "quorum"):
            self.store.apply_prevote_quorum(
                votes[:2], height=1, round_number=0,
                block_hash=self.a, parent_hash=self.parent)

    def test_wrong_height_or_phase_rejected(self):
        votes = self.proof(self.a, 0)
        with self.assertRaisesRegex(LockStateError, "target mismatch"):
            self.store.apply_prevote_quorum(
                votes, height=2, round_number=0,
                block_hash=self.a, parent_hash=self.parent)
        bad = dict(votes[0], phase="PRECOMMIT")
        with self.assertRaisesRegex(LockStateError, "PREVOTE"):
            self.store.apply_prevote_quorum(
                [bad, votes[1], votes[2]], height=1, round_number=0,
                block_hash=self.a, parent_hash=self.parent)


if __name__ == "__main__":
    unittest.main()
