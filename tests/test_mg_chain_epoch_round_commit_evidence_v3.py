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
from mg_chain_round_change_v3 import create_round_change_v3
from mg_chain_epoch_round_commit_evidence_v3 import (
    V3EpochRoundEvidenceError, verify_v3_epoch_round_commit_evidence,
)


class V3EpochRoundCommitEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.journal = V3ValidatorTransitionJournal(
            os.path.join(self.temp.name, "epochs.sqlite3"))
        self.old_keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                         for i in range(1, 5)]
        self.new_keys = [SigningKey.from_secret_exponent(i + 20, curve=NIST256p)
                         for i in range(1, 5)]
        self.old = self.key_map(self.old_keys)
        self.new = self.key_map(self.new_keys)
        self.anchor_hash = validator_set_hash_v3(3, self.old)
        self.anchor = {
            "trusted_initial_epoch": 3,
            "trusted_initial_validator_public_keys": self.old,
            "expected_initial_validator_set_hash": self.anchor_hash,
        }
        proposal = build_validator_set_transition_v3(
            self.old, self.new, current_epoch=3, activation_height=100)
        signatures = [
            sign_validator_set_transition_v3(key, proposal, self.old)
            for key in self.old_keys[:3]
        ]
        self.journal.append_transition(proposal, signatures, **self.anchor)
        self.history_head = self.journal.verify_history(
            **self.anchor)["history_head_hash"]

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def key_map(keys):
        return {
            validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in keys
        }

    def votes(self, keys, validators, epoch, phase, *, height=100,
              round_number=0, block="a" * 64, parent="b" * 64):
        return [
            create_vote_v3(
                key, validators, validator_set_epoch=epoch,
                height=height, round_number=round_number, phase=phase,
                block_hash=block, parent_hash=parent,
            )
            for key in keys[:3]
        ]

    def round_changes(self, *, locked=True, block="a" * 64):
        if not locked:
            return [
                create_round_change_v3(
                    key, self.new, validator_set_epoch=4,
                    height=100, new_round=2)
                for key in self.new_keys[:3]
            ]
        lock_votes = self.votes(
            self.new_keys, self.new, 4, "PREVOTE",
            round_number=1, block=block)
        return [
            create_round_change_v3(
                key, self.new, validator_set_epoch=4,
                height=100, new_round=2, locked_round=1,
                locked_block_hash=block, locked_parent_hash="b" * 64,
                lock_votes=lock_votes,
            )
            for key in self.new_keys[:3]
        ]

    def verify(self, *, round_number=0, block="a" * 64, parent="b" * 64,
               round_changes=None, pin=None, prevotes=None, precommits=None):
        return verify_v3_epoch_round_commit_evidence(
            self.journal, height=100, round_number=round_number,
            block_hash=block, parent_hash=parent,
            prevote_votes=prevotes if prevotes is not None else self.votes(
                self.new_keys, self.new, 4, "PREVOTE",
                round_number=round_number, block=block, parent=parent),
            precommit_votes=precommits if precommits is not None else self.votes(
                self.new_keys, self.new, 4, "PRECOMMIT",
                round_number=round_number, block=block, parent=parent),
            round_change_messages=round_changes,
            **self.anchor,
            expected_history_head_hash=self.history_head if pin is None else pin,
        )

    def test_round_zero_matching_phase_quorums_pass(self):
        result = self.verify()
        self.assertTrue(result["valid"])
        self.assertEqual(result["validator_set_epoch"], 4)
        self.assertEqual(result["lock_binding"], "NO_PRIOR_ROUND")
        self.assertEqual(result["prevote_valid_votes"], 3)
        self.assertEqual(result["precommit_valid_votes"], 3)
        self.assertFalse(result["proposal_authorized"])
        self.assertFalse(result["signing_authorized"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])

    def test_nonzero_round_with_matching_highest_lock_passes(self):
        result = self.verify(
            round_number=2, round_changes=self.round_changes())
        self.assertEqual(result["lock_binding"], "MATCHES_HIGHEST_LOCK")
        self.assertEqual(result["round_change_signers"], 3)
        self.assertEqual(result["selected_lock"]["locked_round"], 1)
        self.assertFalse(result["committed"])

    def test_nonzero_round_without_lock_quorum_passes_as_evidence_only(self):
        result = self.verify(
            round_number=2, round_changes=self.round_changes(locked=False))
        self.assertEqual(result["lock_binding"], "NO_LOCK_IN_QUORUM")
        self.assertIsNone(result["selected_lock"])

    def test_rejects_proposal_conflicting_with_highest_lock(self):
        with self.assertRaisesRegex(V3EpochRoundEvidenceError, "highest verified lock"):
            self.verify(
                round_number=2, block="c" * 64,
                round_changes=self.round_changes())

    def test_rejects_missing_or_malformed_external_history_pin(self):
        for pin in (None, "bad", "F" * 64):
            with self.subTest(pin=pin):
                with self.assertRaises(V3EpochRoundEvidenceError):
                    verify_v3_epoch_round_commit_evidence(
                        self.journal, height=100, round_number=0,
                        block_hash="a" * 64, parent_hash="b" * 64,
                        prevote_votes=self.votes(
                            self.new_keys, self.new, 4, "PREVOTE"),
                        precommit_votes=self.votes(
                            self.new_keys, self.new, 4, "PRECOMMIT"),
                        **self.anchor, expected_history_head_hash=pin,
                    )

    def test_rejects_phase_certificates_for_different_targets(self):
        wrong = self.votes(
            self.new_keys, self.new, 4, "PRECOMMIT", block="c" * 64)
        with self.assertRaisesRegex(V3EpochRoundEvidenceError, "target"):
            self.verify(precommits=wrong)

    def test_rejects_round_change_for_another_epoch(self):
        old_changes = [
            create_round_change_v3(
                key, self.old, validator_set_epoch=3,
                height=100, new_round=2)
            for key in self.old_keys[:3]
        ]
        with self.assertRaises(V3EpochRoundEvidenceError):
            self.verify(round_number=2, round_changes=old_changes)


if __name__ == "__main__":
    unittest.main()
