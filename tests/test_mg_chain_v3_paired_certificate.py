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
from mg_chain_paired_certificate_v3 import (
    V3PairedCertificateError,
    verify_v3_paired_certificates_for_height,
)


class V3PairedCertificateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.journal = V3ValidatorTransitionJournal(
            os.path.join(self.temp.name, "transitions.sqlite"))
        self.old_keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                         for i in range(1, 5)]
        self.new_keys = [SigningKey.from_secret_exponent(i + 40, curve=NIST256p)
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
            "height": 50,
            "round_number": 2,
            "block_hash": "a" * 64,
            "parent_hash": "b" * 64,
        }

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def key_map(keys):
        return {validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der() for key in keys}

    def votes(self, keys, validators, epoch, phase, *, block_hash=None):
        return [create_vote_v3(
            key, validators, validator_set_epoch=epoch,
            height=self.target["height"],
            round_number=self.target["round_number"], phase=phase,
            block_hash=block_hash or self.target["block_hash"],
            parent_hash=self.target["parent_hash"],
        ) for key in keys[:3]]

    def verify(self, prevotes, precommits, **kwargs):
        args = dict(self.target)
        args.update(kwargs)
        return verify_v3_paired_certificates_for_height(
            self.journal, prevotes, precommits, **args, **self.trust,
            expected_history_head_hash=self.appended["history_head_hash"],
        )

    def valid_pair(self):
        return (
            self.votes(self.new_keys, self.new, 4, "PREVOTE"),
            self.votes(self.new_keys, self.new, 4, "PRECOMMIT"),
        )

    def test_accepts_matching_height_bound_phase_certificates(self):
        prevotes, precommits = self.valid_pair()
        result = self.verify(prevotes, precommits)
        self.assertTrue(result["valid"])
        self.assertEqual(result["validator_set_projection"]["validator_set_epoch"], 4)
        self.assertEqual(result["prevote_certificate"]["phase"], "PREVOTE")
        self.assertEqual(result["precommit_certificate"]["phase"], "PRECOMMIT")
        self.assertEqual(result["prevote_certificate"]["block_hash"],
                         result["precommit_certificate"]["block_hash"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["unlock_authorized"])

    def test_rejects_prevote_for_different_block_target(self):
        prevotes, precommits = self.valid_pair()
        prevotes = self.votes(
            self.new_keys, self.new, 4, "PREVOTE", block_hash="c" * 64)
        with self.assertRaises(V3PairedCertificateError):
            self.verify(prevotes, precommits)

    def test_rejects_wrong_phase_in_precommit_certificate(self):
        prevotes, precommits = self.valid_pair()
        precommits = self.votes(self.new_keys, self.new, 4, "PREVOTE")
        with self.assertRaises(V3PairedCertificateError):
            self.verify(prevotes, precommits)

    def test_rejects_old_validator_set_at_activation_boundary(self):
        prevotes, precommits = self.valid_pair()
        prevotes = self.votes(self.old_keys, self.old, 3, "PREVOTE")
        with self.assertRaises(V3PairedCertificateError):
            self.verify(prevotes, precommits)

    def test_rejects_missing_history_pin(self):
        prevotes, precommits = self.valid_pair()
        with self.assertRaises(V3PairedCertificateError):
            verify_v3_paired_certificates_for_height(
                self.journal, prevotes, precommits, **self.target,
                **self.trust, expected_history_head_hash=None)

    def test_rejects_precommit_with_wrong_parent(self):
        prevotes, precommits = self.valid_pair()
        precommits = [create_vote_v3(
            key, self.new, validator_set_epoch=4,
            height=self.target["height"],
            round_number=self.target["round_number"], phase="PRECOMMIT",
            block_hash=self.target["block_hash"], parent_hash="d" * 64,
        ) for key in self.new_keys[:3]]
        with self.assertRaises(V3PairedCertificateError):
            self.verify(prevotes, precommits)


if __name__ == "__main__":
    unittest.main()
