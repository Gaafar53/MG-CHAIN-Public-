import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import create_vote_v3, validator_id_v3
from mg_chain_finality_v3 import (
    V3CertificateError, verify_v3_phase_certificate,
    verify_v3_precommit_certificate,
)


class V3CertificateEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                     for i in range(1, 5)]
        self.public = {
            validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.target = {
            "expected_validator_set_epoch": 7,
            "height": 12,
            "round_number": 2,
            "phase": "PRECOMMIT",
            "block_hash": "a" * 64,
            "parent_hash": "b" * 64,
        }
        self.votes = [
            create_vote_v3(
                key, self.public, validator_set_epoch=7,
                height=12, round_number=2, phase="PRECOMMIT",
                block_hash="a" * 64, parent_hash="b" * 64,
            )
            for key in self.keys[:3]
        ]

    def verify(self, votes=None, **overrides):
        args = dict(self.target)
        args.update(overrides)
        return verify_v3_phase_certificate(
            self.votes if votes is None else votes,
            self.public, **args)

    def test_valid_precommit_quorum_is_evidence_only(self):
        result = verify_v3_precommit_certificate(
            self.votes, self.public, expected_validator_set_epoch=7,
            height=12, round_number=2, block_hash="a" * 64,
            parent_hash="b" * 64)
        self.assertTrue(result["valid"])
        self.assertEqual(result["valid_votes"], 3)
        self.assertEqual(result["quorum_required"], 3)
        self.assertFalse(result["unlock_authorized"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_rejects_insufficient_quorum(self):
        with self.assertRaisesRegex(V3CertificateError, "quorum"):
            self.verify(self.votes[:2])

    def test_rejects_duplicate_signer(self):
        with self.assertRaisesRegex(V3CertificateError, "duplicate"):
            self.verify([self.votes[0], self.votes[0], self.votes[1]])

    def test_rejects_mixed_target_and_wrong_parent(self):
        changed = dict(self.votes[2])
        changed["parent_hash"] = "c" * 64
        with self.assertRaisesRegex(V3CertificateError, "target"):
            self.verify([self.votes[0], self.votes[1], changed])
        with self.assertRaisesRegex(V3CertificateError, "target"):
            self.verify(parent_hash="c" * 64)

    def test_rejects_wrong_phase(self):
        with self.assertRaisesRegex(V3CertificateError, "phase"):
            self.verify(phase="PREVOTE")

    def test_rejects_wrong_epoch_or_validator_set_hash(self):
        with self.assertRaisesRegex(V3CertificateError, "epoch|validator-set"):
            self.verify(expected_validator_set_epoch=8)
        changed = dict(self.votes[2])
        changed["validator_set_hash"] = "c" * 64
        with self.assertRaisesRegex(V3CertificateError, "validator-set"):
            self.verify([self.votes[0], self.votes[1], changed])

    def test_rejects_malformed_validator_identity_without_type_error(self):
        changed = dict(self.votes[2])
        changed["validator_id"] = ["not", "an", "identity"]
        with self.assertRaisesRegex(V3CertificateError, "identity"):
            self.verify([self.votes[0], self.votes[1], changed])

    def test_rejects_more_votes_than_active_validators(self):
        # Five entries exceed the four-member set. The duplicate is deliberate:
        # the verifier must reject the oversized certificate before signer checks.
        with self.assertRaisesRegex(V3CertificateError, "more votes"):
            self.verify([self.votes[0], self.votes[0], *self.votes])

    def test_rejects_invalid_signature(self):
        changed = dict(self.votes[2])
        changed["signature"] = "AAAA"
        with self.assertRaises(V3CertificateError):
            self.verify([self.votes[0], self.votes[1], changed])

    def test_rejects_malformed_validator_set(self):
        with self.assertRaisesRegex(V3CertificateError, "validator set"):
            verify_v3_phase_certificate(
                self.votes, dict(list(self.public.items())[:3]),
                **self.target)


if __name__ == "__main__":
    unittest.main()
