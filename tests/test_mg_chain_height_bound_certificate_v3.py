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
from mg_chain_validator_transition_journal_v3 import (
    V3ValidatorTransitionJournal,
)
from mg_chain_height_bound_certificate_v3 import (
    V3HeightCertificateError, verify_v3_phase_certificate_for_height,
)


class V3HeightBoundCertificateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.journal = V3ValidatorTransitionJournal(
            os.path.join(self.temp.name, "transitions.sqlite"))
        self.old_keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                         for i in range(1, 5)]
        self.new_keys = [SigningKey.from_secret_exponent(i + 30, curve=NIST256p)
                         for i in range(1, 5)]
        self.old = self.key_map(self.old_keys)
        self.new = self.key_map(self.new_keys)
        self.anchor_hash = validator_set_hash_v3(3, self.old)
        self.trust = {
            "trusted_initial_epoch": 3,
            "trusted_initial_validator_public_keys": self.old,
            "expected_initial_validator_set_hash": self.anchor_hash,
        }
        proposal = build_validator_set_transition_v3(
            self.old, self.new, current_epoch=3, activation_height=50)
        signatures = [
            sign_validator_set_transition_v3(key, proposal, self.old)
            for key in self.old_keys[:3]
        ]
        self.appended = self.journal.append_transition(
            proposal, signatures, **self.trust)
        self.target = {
            "phase": "PRECOMMIT",
            "round_number": 0,
            "block_hash": "a" * 64,
            "parent_hash": "b" * 64,
        }

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def key_map(keys):
        return {validator_id_v3(k.get_verifying_key().to_der()):
                k.get_verifying_key().to_der() for k in keys}

    def votes(self, keys, validators, epoch, height):
        return [create_vote_v3(
            key, validators, validator_set_epoch=epoch,
            height=height, round_number=0, phase="PRECOMMIT",
            block_hash="a" * 64, parent_hash="b" * 64,
        ) for key in keys[:3]]

    def verify(self, votes, height, **kwargs):
        kwargs.setdefault("expected_history_head_hash",
                          self.appended["history_head_hash"])
        return verify_v3_phase_certificate_for_height(
            self.journal, votes, height=height, **self.target,
            **self.trust, **kwargs)

    def test_old_set_valid_before_activation_height(self):
        votes = self.votes(self.old_keys, self.old, 3, 49)
        result = self.verify(votes, 49)
        self.assertEqual(result["validator_set_projection"]["validator_set_epoch"], 3)
        self.assertTrue(result["valid"])
        self.assertFalse(result["finalized"])

    def test_new_set_valid_at_activation_height(self):
        votes = self.votes(self.new_keys, self.new, 4, 50)
        result = self.verify(votes, 50)
        self.assertEqual(result["validator_set_projection"]["validator_set_epoch"], 4)
        self.assertTrue(result["valid"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["unlock_authorized"])

    def test_rejects_old_set_votes_at_activation_height(self):
        votes = self.votes(self.old_keys, self.old, 3, 50)
        with self.assertRaises(V3HeightCertificateError):
            self.verify(votes, 50)

    def test_rejects_missing_external_journal_head(self):
        votes = self.votes(self.new_keys, self.new, 4, 50)
        with self.assertRaisesRegex(
                V3HeightCertificateError, "externally pinned"):
            self.verify(votes, 50, expected_history_head_hash=None)

    def test_rejects_wrong_external_journal_head(self):
        votes = self.votes(self.new_keys, self.new, 4, 50)
        with self.assertRaises(V3HeightCertificateError):
            self.verify(votes, 50, expected_history_head_hash="f" * 64)


if __name__ == "__main__":
    unittest.main()
