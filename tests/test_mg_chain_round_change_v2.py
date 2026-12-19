import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_consensus_votes_v2 import V2PrevoteJournal
from mg_chain_round_change_v2 import (
    V2RoundChangeError, sign_v2_round_change,
    verify_v2_round_change_certificate,
)


class V2RoundChangeTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                     for i in range(1, 5)]
        self.validators = {
            validator_id_v2(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.height = 41
        self.new_round = 3
        self.block = "a" * 64
        self.parent = "b" * 64

    def _messages(self, locks):
        return [
            sign_v2_round_change(
                key, height=self.height, new_round=self.new_round, lock=lock,
            )
            for key, lock in zip(self.keys[:3], locks)
        ]

    def _proof(self, lock, signers=(0, 1, 2)):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            journal = V2PrevoteJournal(
                str(Path(directory) / "votes.sqlite"), self.validators,
            )
            votes = [
                journal.sign_prevote_once(
                    self.keys[index], height=self.height,
                    round_number=lock["round"],
                    block_hash=lock["block_hash"],
                    parent_hash=lock["parent_hash"],
                )
                for index in signers
            ]
            return {
                "height": self.height, "round": lock["round"],
                "block_hash": lock["block_hash"],
                "parent_hash": lock["parent_hash"], "prevotes": votes,
            }

    def test_quorum_without_locks_is_evidence_only(self):
        result = verify_v2_round_change_certificate(
            self._messages([None, None, None]), self.validators,
            height=self.height, new_round=self.new_round,
            lock_proofs_by_validator={},
        )
        self.assertTrue(result["valid"])
        self.assertIsNone(result["highest_lock"])
        self.assertFalse(result["unlocked"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_valid_lock_proofs_are_bound_to_each_report(self):
        lock = {"round": 1, "block_hash": self.block,
                "parent_hash": self.parent}
        messages = self._messages([lock, lock, None])
        proof = self._proof(lock)
        proofs = {
            messages[0]["validator_id"]: proof,
            messages[1]["validator_id"]: proof,
        }
        result = verify_v2_round_change_certificate(
            messages, self.validators, height=self.height,
            new_round=self.new_round, lock_proofs_by_validator=proofs,
        )
        self.assertEqual(result["verified_lock_count"], 2)
        self.assertEqual(result["highest_lock"]["round"], 1)
        self.assertFalse(result["ambiguous"])
        self.assertFalse(result["unlocked"])

    def test_missing_or_extra_lock_proof_is_rejected(self):
        lock = {"round": 1, "block_hash": self.block,
                "parent_hash": self.parent}
        messages = self._messages([lock, None, None])
        with self.assertRaisesRegex(V2RoundChangeError, "exactly one proof"):
            verify_v2_round_change_certificate(
                messages, self.validators, height=self.height,
                new_round=self.new_round, lock_proofs_by_validator={},
            )
        proof = self._proof(lock)
        with self.assertRaisesRegex(V2RoundChangeError, "exactly one proof"):
            verify_v2_round_change_certificate(
                messages, self.validators, height=self.height,
                new_round=self.new_round,
                lock_proofs_by_validator={
                    messages[0]["validator_id"]: proof,
                    messages[1]["validator_id"]: proof,
                },
            )

    def test_reporter_must_be_in_its_lock_proof(self):
        lock = {"round": 1, "block_hash": self.block,
                "parent_hash": self.parent}
        messages = self._messages([lock, None, None])
        proof = self._proof(lock, signers=(1, 2, 3))
        with self.assertRaisesRegex(V2RoundChangeError, "omits"):
            verify_v2_round_change_certificate(
                messages, self.validators, height=self.height,
                new_round=self.new_round,
                lock_proofs_by_validator={messages[0]["validator_id"]: proof},
            )

    def test_conflicting_highest_round_is_ambiguous(self):
        first = {"round": 1, "block_hash": "c" * 64,
                 "parent_hash": self.parent}
        second = {"round": 1, "block_hash": "d" * 64,
                  "parent_hash": self.parent}
        messages = self._messages([first, second, None])
        proofs = {
            messages[0]["validator_id"]: self._proof(first),
            messages[1]["validator_id"]: self._proof(second),
        }
        result = verify_v2_round_change_certificate(
            messages, self.validators, height=self.height,
            new_round=self.new_round, lock_proofs_by_validator=proofs,
        )
        self.assertTrue(result["ambiguous"])
        self.assertIsNone(result["highest_lock"])
        self.assertEqual(result["status"], "VERIFIED_V2_LOCK_EVIDENCE_AMBIGUOUS")

    def test_duplicate_or_insufficient_signers_are_rejected(self):
        messages = self._messages([None, None, None])
        with self.assertRaisesRegex(V2RoundChangeError, "Duplicate"):
            verify_v2_round_change_certificate(
                [messages[0], messages[0], messages[2]], self.validators,
                height=self.height, new_round=self.new_round,
                lock_proofs_by_validator={},
            )
        with self.assertRaisesRegex(V2RoundChangeError, "quorum"):
            verify_v2_round_change_certificate(
                messages[:2], self.validators, height=self.height,
                new_round=self.new_round, lock_proofs_by_validator={},
            )

    def test_wrong_protocol_and_legacy_message_are_rejected(self):
        messages = self._messages([None, None, None])
        messages[0]["protocol_version"] = 1
        with self.assertRaises(V2RoundChangeError):
            verify_v2_round_change_certificate(
                messages, self.validators, height=self.height,
                new_round=self.new_round, lock_proofs_by_validator={},
            )
        legacy = {"height": self.height, "new_round": self.new_round}
        with self.assertRaises(V2RoundChangeError):
            verify_v2_round_change_certificate(
                [legacy], self.validators, height=self.height,
                new_round=self.new_round, lock_proofs_by_validator={},
            )


if __name__ == "__main__":
    unittest.main()
