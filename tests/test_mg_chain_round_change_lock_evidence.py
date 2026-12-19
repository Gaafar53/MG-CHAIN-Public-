import hashlib
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus import ValidatorSet
from mg_chain_consensus_votes import PhaseVoteJournal
from mg_chain_round_change import sign_round_change
from mg_chain_round_change_lock_evidence import (
    RoundChangeLockEvidenceError, verify_round_change_lock_evidence,
)


class RoundChangeLockEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + hashlib.sha256(key.get_verifying_key().to_der()).hexdigest():
            key.get_verifying_key().to_der() for key in self.keys
        }
        self.validators = ValidatorSet(public)
        self.ids = list(self.validators.validator_ids)
        self.keys_by_id = {
            "mgp1-" + hashlib.sha256(key.get_verifying_key().to_der()).hexdigest(): key
            for key in self.keys
        }
        self.parent = "c" * 64
        self.a = "a" * 64
        self.b = "b" * 64

    def _proof(self, block_hash, round_number, *, height=21, reporter_id=None):
        reporter_id = reporter_id or self.ids[0]
        selected_ids = [reporter_id] + [
            identity for identity in self.ids if identity != reporter_id
        ][:2]
        with tempfile.TemporaryDirectory() as tmp:
            journal = PhaseVoteJournal(str(Path(tmp) / "votes.sqlite"))
            votes = [
                journal.sign_once(
                    self.keys_by_id[identity], height=height,
                    round_number=round_number, phase="PREVOTE",
                    block_hash=block_hash, parent_hash=self.parent,
                )
                for identity in selected_ids
            ]
        return {
            "height": height, "round": round_number,
            "block_hash": block_hash, "parent_hash": self.parent,
            "prevotes": votes,
        }

    def _messages(self, locks):
        by_id = {
            "mgp1-" + hashlib.sha256(key.get_verifying_key().to_der()).hexdigest(): key
            for key in self.keys
        }
        return [
            sign_round_change(
                by_id[identity], height=21, new_round=4, lock=lock
            )
            for identity, lock in zip(self.ids[:3], locks)
        ]

    def test_verifies_each_reported_lock_and_summarizes_highest(self):
        lock0 = {"round": 1, "block_hash": self.a, "parent_hash": self.parent}
        lock2 = {"round": 2, "block_hash": self.b, "parent_hash": self.parent}
        messages = self._messages([lock0, lock2, None])
        result = verify_round_change_lock_evidence(
            messages, self.validators, height=21, new_round=4,
            lock_proofs_by_validator={
                self.ids[0]: self._proof(self.a, 1),
                self.ids[1]: self._proof(self.b, 2, reporter_id=self.ids[1]),
            },
        )
        self.assertEqual(result["highest_lock"]["round"], 2)
        self.assertEqual(result["highest_lock"]["block_hash"], self.b)
        self.assertFalse(result["unlocked"])
        self.assertEqual(result["status"], "VERIFIED_LOCK_EVIDENCE_ONLY")

    def test_missing_or_extra_proof_is_rejected(self):
        lock = {"round": 1, "block_hash": self.a, "parent_hash": self.parent}
        messages = self._messages([lock, None, None])
        with self.assertRaisesRegex(RoundChangeLockEvidenceError, "requires exactly one"):
            verify_round_change_lock_evidence(
                messages, self.validators, height=21, new_round=4,
                lock_proofs_by_validator={},
            )
        with self.assertRaisesRegex(RoundChangeLockEvidenceError, "requires exactly one"):
            verify_round_change_lock_evidence(
                messages, self.validators, height=21, new_round=4,
                lock_proofs_by_validator={
                    self.ids[0]: self._proof(self.a, 1),
                    self.ids[1]: self._proof(self.b, 1),
                },
            )

    def test_wrong_target_proof_is_rejected(self):
        lock = {"round": 1, "block_hash": self.a, "parent_hash": self.parent}
        messages = self._messages([lock, None, None])
        with self.assertRaisesRegex(RoundChangeLockEvidenceError, "Invalid lock proof"):
            verify_round_change_lock_evidence(
                messages, self.validators, height=21, new_round=4,
                lock_proofs_by_validator={self.ids[0]: self._proof(self.b, 1)},
            )

    def test_conflicting_highest_locks_fail_closed(self):
        lock_a = {"round": 2, "block_hash": self.a, "parent_hash": self.parent}
        lock_b = {"round": 2, "block_hash": self.b, "parent_hash": self.parent}
        messages = self._messages([lock_a, lock_b, None])
        result = verify_round_change_lock_evidence(
            messages, self.validators, height=21, new_round=4,
            lock_proofs_by_validator={
                self.ids[0]: self._proof(self.a, 2),
                self.ids[1]: self._proof(self.b, 2, reporter_id=self.ids[1]),
            },
        )
        self.assertTrue(result["ambiguous"])
        self.assertIsNone(result["highest_lock"])
        self.assertFalse(result["unlocked"])
        self.assertEqual(result["status"], "VERIFIED_LOCK_EVIDENCE_AMBIGUOUS")

    def test_reporter_must_be_a_signer_in_its_lock_proof(self):
        lock = {"round": 1, "block_hash": self.a, "parent_hash": self.parent}
        messages = self._messages([lock, None, None])
        # A valid quorum that excludes the reporting validator is not proof
        # that this particular validator held the reported lock.
        with tempfile.TemporaryDirectory() as tmp:
            journal = PhaseVoteJournal(str(Path(tmp) / "votes.sqlite"))
            votes = [
                journal.sign_once(
                    key, height=21, round_number=1, phase="PREVOTE",
                    block_hash=self.a, parent_hash=self.parent,
                )
                for identity in self.ids[1:4]
                for key in [self.keys_by_id[identity]]
            ]
        proof = {
            "height": 21, "round": 1,
            "block_hash": self.a, "parent_hash": self.parent,
            "prevotes": votes,
        }
        with self.assertRaisesRegex(
            RoundChangeLockEvidenceError,
            "does not include reporting validator",
        ):
            verify_round_change_lock_evidence(
                messages, self.validators, height=21, new_round=4,
                lock_proofs_by_validator={self.ids[0]: proof},
            )

    def test_lock_proof_votes_are_bound_to_network_chain_and_protocol(self):
        lock = {"round": 1, "block_hash": self.a, "parent_hash": self.parent}
        messages = self._messages([lock, None, None])
        for field, wrong_value in (
            ("network", "OTHER-NETWORK"),
            ("chain_id", 999999),
            ("protocol_version", 999),
        ):
            with self.subTest(field=field):
                proof = self._proof(self.a, 1)
                proof["prevotes"][0][field] = wrong_value
                with self.assertRaisesRegex(
                    RoundChangeLockEvidenceError, "Invalid lock proof"
                ):
                    verify_round_change_lock_evidence(
                        messages, self.validators, height=21, new_round=4,
                        lock_proofs_by_validator={self.ids[0]: proof},
                    )

    def test_round_change_quorum_still_required(self):
        lock = {"round": 1, "block_hash": self.a, "parent_hash": self.parent}
        messages = self._messages([lock, None, None])[:2]
        with self.assertRaises(RoundChangeLockEvidenceError):
            verify_round_change_lock_evidence(
                messages, self.validators, height=21, new_round=4,
                lock_proofs_by_validator={self.ids[0]: self._proof(self.a, 1, reporter_id=self.ids[0])},
            )


if __name__ == "__main__":
    unittest.main()
