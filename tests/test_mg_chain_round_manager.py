import hashlib
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus import ValidatorSet
from mg_chain_locking import LockStateStore
from mg_chain_round_change import sign_round_change
from mg_chain_round_manager import RoundManager, RoundManagerError


class RoundManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + hashlib.sha256(k.get_verifying_key().to_der()).hexdigest():
            k.get_verifying_key().to_der() for k in self.keys
        }
        self.validators = ValidatorSet(public)
        self.path = str(Path(self.tmp.name) / "rounds.sqlite")
        self.lock_path = str(Path(self.tmp.name) / "locks.sqlite")
        self.lock_store = LockStateStore(self.lock_path, self.validators)
        self.manager = RoundManager(self.path, self.validators, self.lock_store)

    def tearDown(self):
        self.tmp.cleanup()

    def certificate(self, height, new_round):
        return [
            sign_round_change(key, height=height, new_round=new_round)
            for key in self.keys[:3]
        ]

    def test_round_advances_only_with_quorum_and_survives_restart(self):
        result = self.manager.advance(
            self.certificate(5, 2), height=5, new_round=2)
        self.assertEqual(result["current_round"], 2)
        restored = RoundManager(
            self.path, self.validators, self.lock_store)
        self.assertEqual(restored.current_round(5), 2)
        self.assertFalse(result["unlocked"])
        self.assertFalse(result["finalized"])

    def test_insufficient_or_wrong_target_certificate_does_not_advance(self):
        with self.assertRaisesRegex(RoundManagerError, "quorum"):
            self.manager.advance(
                self.certificate(5, 1)[:2], height=5, new_round=1)
        with self.assertRaisesRegex(RoundManagerError, "target mismatch"):
            self.manager.advance(
                self.certificate(5, 1), height=6, new_round=1)
        self.assertEqual(self.manager.current_round(5), 0)

    def test_stale_or_same_round_certificate_rejected(self):
        self.manager.advance(self.certificate(5, 2), height=5, new_round=2)
        with self.assertRaisesRegex(RoundManagerError, "monotonically"):
            self.manager.advance(
                self.certificate(5, 2), height=5, new_round=2)
        with self.assertRaisesRegex(RoundManagerError, "monotonically"):
            self.manager.advance(
                self.certificate(5, 1), height=5, new_round=1)

    def test_round_change_never_clears_existing_lock(self):
        block = "a" * 64
        parent = "b" * 64
        self.lock_store.apply_prevote_quorum(
            self._prevotes(block, parent), height=9, round_number=0,
            block_hash=block, parent_hash=parent)
        before = self.lock_store.get_lock(9)
        result = self.manager.advance(
            self.certificate(9, 1), height=9, new_round=1)
        after = self.lock_store.get_lock(9)
        self.assertEqual(before, after)
        self.assertEqual(result["lock_preserved"], before)
        self.assertFalse(result["unlocked"])

    def test_conflicting_lock_reports_do_not_authorize_unlock_or_proposal(self):
        block = "a" * 64
        parent = "b" * 64
        self.lock_store.apply_prevote_quorum(
            self._prevotes(block, parent, height=10), height=10, round_number=0,
            block_hash=block, parent_hash=parent)
        before = self.lock_store.get_lock(10)

        conflicting_reports = [
            sign_round_change(
                key, height=10, new_round=2,
                lock={"round": 0,
                      "block_hash": ("c" if index == 0 else "d") * 64,
                      "parent_hash": parent},
            )
            for index, key in enumerate(self.keys[:3])
        ]
        result = self.manager.advance(
            conflicting_reports, height=10, new_round=2)

        self.assertEqual(self.lock_store.get_lock(10), before)
        self.assertEqual(result["lock_preserved"], before)
        self.assertFalse(result["unlocked"])
        self.assertFalse(result["finalized"])
        self.assertEqual(result["status"], "ROUND_ADVANCED_ONLY")

    def test_round_advance_and_restart_preserve_the_exact_lock(self):
        block = "e" * 64
        parent = "f" * 64
        self.lock_store.apply_prevote_quorum(
            self._prevotes(block, parent, height=12), height=12,
            round_number=0, block_hash=block, parent_hash=parent)
        before = self.lock_store.get_lock(12)

        result = self.manager.advance(
            self.certificate(12, 3), height=12, new_round=3)
        self.assertEqual(result["lock_preserved"], before)

        restored_store = LockStateStore(self.lock_path, self.validators)
        restored_manager = RoundManager(
            self.path, self.validators, restored_store)
        self.assertEqual(restored_manager.current_round(12), 3)
        self.assertEqual(restored_store.get_lock(12), before)
        self.assertFalse(result["unlocked"])
        self.assertFalse(result["finalized"])

    def test_conflicting_lock_reports_cannot_clear_lock_after_restart(self):
        block = "1" * 64
        parent = "2" * 64
        self.lock_store.apply_prevote_quorum(
            self._prevotes(block, parent, height=14), height=14,
            round_number=0, block_hash=block, parent_hash=parent)
        before = self.lock_store.get_lock(14)

        reports = [
            sign_round_change(
                key, height=14, new_round=5,
                lock={
                    "round": 2,
                    "block_hash": ("3" if index % 2 == 0 else "4") * 64,
                    "parent_hash": parent,
                },
            )
            for index, key in enumerate(self.keys[:3])
        ]
        result = self.manager.advance(reports, height=14, new_round=5)
        self.assertEqual(result["lock_preserved"], before)

        restored_store = LockStateStore(self.lock_path, self.validators)
        restored = RoundManager(self.path, self.validators, restored_store)
        self.assertEqual(restored.current_round(14), 5)
        self.assertEqual(restored_store.get_lock(14), before)
        self.assertFalse(result["unlocked"])
        self.assertFalse(result["finalized"])

    def _prevotes(self, block, parent, height=9):
        from mg_chain_consensus_votes import PhaseVoteJournal
        votes = []
        for i, key in enumerate(self.keys[:3]):
            journal = PhaseVoteJournal(
                str(Path(self.tmp.name) / f"prevote-{i}.sqlite"))
            votes.append(journal.sign_once(
                key, height=height, round_number=0, phase="PREVOTE",
                block_hash=block, parent_hash=parent))
        return votes


if __name__ == "__main__":
    unittest.main()
