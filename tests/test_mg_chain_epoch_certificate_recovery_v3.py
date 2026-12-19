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
from mg_chain_epoch_certificate_recovery_v3 import (
    V3EpochCertificateRecoveryError,
    verify_v3_epoch_bound_phase_certificate,
    verify_v3_epoch_bound_phase_certificate_pair,
)


class V3EpochBoundCertificateRecoveryTests(unittest.TestCase):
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
        self.history_head_hash = self.journal.verify_history(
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

    def votes(self, keys, validator_set, epoch, height, phase,
              block_hash="a" * 64, parent_hash="b" * 64,
              round_number=0):
        return [
            create_vote_v3(
                key, validator_set, validator_set_epoch=epoch,
                height=height, round_number=round_number, phase=phase,
                block_hash=block_hash, parent_hash=parent_hash,
            )
            for key in keys[:3]
        ]

    def verify(self, height, votes, phase="PRECOMMIT", **kwargs):
        kwargs.setdefault("expected_history_head_hash", self.history_head_hash)
        return verify_v3_epoch_bound_phase_certificate(
            self.journal, votes, height=height, phase=phase,
            round_number=0, block_hash="a" * 64, parent_hash="b" * 64,
            **self.anchor, **kwargs,
        )

    def verify_pair(self, height, prevotes, precommits, *,
                    round_number=0, block_hash="a" * 64,
                    parent_hash="b" * 64, **kwargs):
        kwargs.setdefault("expected_history_head_hash", self.history_head_hash)
        return verify_v3_epoch_bound_phase_certificate_pair(
            self.journal, prevotes, precommits, height=height,
            round_number=round_number, block_hash=block_hash,
            parent_hash=parent_hash, **self.anchor, **kwargs,
        )

    def test_uses_previous_set_before_activation_height(self):
        votes = self.votes(self.old_keys, self.old, 3, 99, "PRECOMMIT")
        result = self.verify(99, votes)
        self.assertEqual(result["validator_set_epoch"], 3)
        self.assertEqual(result["valid_votes"], 3)
        self.assertFalse(result["activated"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])

    def test_uses_next_set_at_inclusive_activation_height(self):
        votes = self.votes(self.new_keys, self.new, 4, 100, "PRECOMMIT")
        result = self.verify(100, votes)
        self.assertEqual(result["validator_set_epoch"], 4)
        self.assertEqual(result["applied_transition_count"], 1)
        self.assertEqual(result["validator_set_hash"],
                         validator_set_hash_v3(4, self.new))

    def test_rejects_previous_set_votes_at_activation_height(self):
        stale_votes = self.votes(self.old_keys, self.old, 3, 100, "PRECOMMIT")
        with self.assertRaisesRegex(V3EpochCertificateRecoveryError, "does not match"):
            self.verify(100, stale_votes)

    def test_rejects_new_set_votes_before_activation_height(self):
        premature_votes = self.votes(self.new_keys, self.new, 4, 99, "PRECOMMIT")
        with self.assertRaisesRegex(V3EpochCertificateRecoveryError, "does not match"):
            self.verify(99, premature_votes)

    def test_rejects_history_rollback_when_external_head_is_pinned(self):
        votes = self.votes(self.new_keys, self.new, 4, 100, "PRECOMMIT")
        with self.assertRaisesRegex(V3EpochCertificateRecoveryError, "history"):
            self.verify(100, votes, expected_history_head_hash="f" * 64)


    def test_single_phase_rejects_missing_or_malformed_external_pin(self):
        votes = self.votes(self.new_keys, self.new, 4, 100, "PRECOMMIT")
        for invalid in (None, "not-a-hash", "F" * 64):
            with self.subTest(pin=invalid):
                with self.assertRaisesRegex(
                        V3EpochCertificateRecoveryError, "externally pinned"):
                    self.verify(100, votes, expected_history_head_hash=invalid)

    def test_phase_pair_rejects_missing_external_pin(self):
        prevotes = self.votes(self.new_keys, self.new, 4, 100, "PREVOTE")
        precommits = self.votes(self.new_keys, self.new, 4, 100, "PRECOMMIT")
        with self.assertRaisesRegex(
                V3EpochCertificateRecoveryError, "externally pinned"):
            self.verify_pair(
                100, prevotes, precommits, expected_history_head_hash=None)

    def test_result_is_explicitly_evidence_only(self):
        votes = self.votes(self.new_keys, self.new, 4, 100, "PRECOMMIT")
        result = self.verify(100, votes)
        self.assertEqual(
            result["status"], "VERIFIED_EPOCH_BOUND_CERTIFICATE_EVIDENCE_ONLY")
        self.assertFalse(result["canonical_chain_changed"])

    def test_accepts_matching_prevote_and_precommit_quorums_from_one_epoch(self):
        prevotes = self.votes(self.new_keys, self.new, 4, 100, "PREVOTE")
        precommits = self.votes(self.new_keys, self.new, 4, 100, "PRECOMMIT")
        result = self.verify_pair(100, prevotes, precommits)
        self.assertEqual(result["phases"], ["PREVOTE", "PRECOMMIT"])
        self.assertEqual(result["prevote_valid_votes"], 3)
        self.assertEqual(result["precommit_valid_votes"], 3)
        self.assertEqual(result["validator_set_epoch"], 4)
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_rejects_precommit_for_different_block_target(self):
        prevotes = self.votes(self.new_keys, self.new, 4, 100, "PREVOTE")
        precommits = self.votes(
            self.new_keys, self.new, 4, 100, "PRECOMMIT", block_hash="c" * 64)
        with self.assertRaisesRegex(V3EpochCertificateRecoveryError, "does not match"):
            self.verify_pair(100, prevotes, precommits)

    def test_rejects_insufficient_quorum_in_either_phase(self):
        prevotes = self.votes(self.new_keys, self.new, 4, 100, "PREVOTE")[:2]
        precommits = self.votes(self.new_keys, self.new, 4, 100, "PRECOMMIT")
        with self.assertRaisesRegex(V3EpochCertificateRecoveryError, "quorum"):
            self.verify_pair(100, prevotes, precommits)

    def test_rejects_precommit_for_different_parent_hash(self):
        prevotes = self.votes(self.new_keys, self.new, 4, 100, "PREVOTE")
        precommits = self.votes(
            self.new_keys, self.new, 4, 100, "PRECOMMIT",
            parent_hash="c" * 64)
        with self.assertRaisesRegex(V3EpochCertificateRecoveryError, "does not match"):
            self.verify_pair(100, prevotes, precommits)

    def test_rejects_precommit_for_different_round(self):
        prevotes = self.votes(
            self.new_keys, self.new, 4, 100, "PREVOTE", round_number=0)
        precommits = self.votes(
            self.new_keys, self.new, 4, 100, "PRECOMMIT", round_number=1)
        with self.assertRaisesRegex(V3EpochCertificateRecoveryError, "does not match"):
            self.verify_pair(100, prevotes, precommits)

    def test_rejects_wrong_phase_in_prevote_bundle(self):
        prevotes = self.votes(self.new_keys, self.new, 4, 100, "PRECOMMIT")
        precommits = self.votes(self.new_keys, self.new, 4, 100, "PRECOMMIT")
        with self.assertRaisesRegex(V3EpochCertificateRecoveryError, "does not match"):
            self.verify_pair(100, prevotes, precommits)

    def test_rejects_old_epoch_evidence_after_activation(self):
        prevotes = self.votes(self.old_keys, self.old, 3, 100, "PREVOTE")
        precommits = self.votes(self.new_keys, self.new, 4, 100, "PRECOMMIT")
        with self.assertRaisesRegex(V3EpochCertificateRecoveryError, "does not match"):
            self.verify_pair(100, prevotes, precommits)


if __name__ == "__main__":
    unittest.main()
