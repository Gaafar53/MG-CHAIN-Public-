import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import create_vote_v3, validator_id_v3
from mg_chain_consensus_votes_v4 import (
    V4VoteError, create_vote_v4, validator_id_v4,
    validator_set_hash_v4, verify_vote_v4,
)
from mg_chain_finality_v4 import (
    V4CertificateError, verify_v4_phase_certificate,
    verify_v4_precommit_certificate,
)


class V4VoteTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                     for i in range(1, 5)]
        self.public = {
            validator_id_v4(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.target = {
            "validator_set_epoch": 7,
            "height": 12,
            "round_number": 2,
            "phase": "PREVOTE",
            "block_hash": "a" * 64,
            "parent_hash": "b" * 64,
        }
        self.vote = create_vote_v4(
            self.keys[0], self.public, **self.target,
        )

    def test_vote_is_bound_to_v4_domain_epoch_and_validator_set(self):
        self.assertEqual(self.vote["protocol_version"], 4)
        self.assertEqual(self.vote["validator_set_epoch"], 7)
        self.assertEqual(self.vote["validator_set_hash"],
                         validator_set_hash_v4(7, self.public))
        self.assertTrue(verify_vote_v4(
            self.vote, self.public, expected_validator_set_epoch=7))

    def test_rejects_v3_vote_in_v4_verifier(self):
        v3_public = {
            validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        v3_vote = create_vote_v3(
            self.keys[0], v3_public, validator_set_epoch=7,
            height=12, round_number=2, phase="PREVOTE",
            block_hash="a" * 64, parent_hash="b" * 64,
        )
        with self.assertRaisesRegex(V4VoteError, "protocol version mismatch"):
            verify_vote_v4(v3_vote, self.public, expected_validator_set_epoch=7)

    def test_rejects_wrong_epoch_target_signature_or_protocol(self):
        with self.assertRaisesRegex(V4VoteError, "epoch"):
            verify_vote_v4(self.vote, self.public, expected_validator_set_epoch=8)
        for field, replacement in (("block_hash", "c" * 64),
                                   ("protocol_version", 3),
                                   ("chain_id", 99),
                                   ("signature", "AAAA")):
            changed = dict(self.vote, **{field: replacement})
            with self.subTest(field=field), self.assertRaises(V4VoteError):
                verify_vote_v4(changed, self.public,
                               expected_validator_set_epoch=7)

    def test_rejects_changed_set_and_noncanonical_signature_base64(self):
        changed_set = dict(self.public)
        changed_set.pop(next(iter(changed_set)))
        replacement = SigningKey.from_secret_exponent(99, curve=NIST256p)
        replacement_der = replacement.get_verifying_key().to_der()
        changed_set[validator_id_v4(replacement_der)] = replacement_der
        with self.assertRaises(V4VoteError):
            verify_vote_v4(self.vote, changed_set,
                           expected_validator_set_epoch=7)
        bad = dict(self.vote, signature=self.vote["signature"] + "\n")
        with self.assertRaises(V4VoteError):
            verify_vote_v4(bad, self.public, expected_validator_set_epoch=7)

    def test_rejects_malformed_set_and_nonmember_signer(self):
        with self.assertRaisesRegex(V4VoteError, "4 to 1000"):
            validator_set_hash_v4(7, dict(list(self.public.items())[:3]))
        outsider = SigningKey.from_secret_exponent(88, curve=NIST256p)
        with self.assertRaisesRegex(V4VoteError, "not in the active"):
            create_vote_v4(outsider, self.public, **self.target)


class V4CertificateEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.from_secret_exponent(i + 20, curve=NIST256p)
                     for i in range(4)]
        self.public = {
            validator_id_v4(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.votes = [
            create_vote_v4(
                key, self.public, validator_set_epoch=3,
                height=2, round_number=0, phase="PRECOMMIT",
                block_hash="d" * 64, parent_hash="e" * 64,
            )
            for key in self.keys[:3]
        ]
        self.expected = {
            "expected_validator_set_epoch": 3,
            "phase": "PRECOMMIT",
            "height": 2,
            "round_number": 0,
            "block_hash": "d" * 64,
            "parent_hash": "e" * 64,
        }

    def verify(self, votes=None, **overrides):
        target = dict(self.expected)
        target.update(overrides)
        return verify_v4_phase_certificate(
            self.votes if votes is None else votes,
            self.public, **target,
        )

    def test_valid_precommit_quorum_is_evidence_only(self):
        result = verify_v4_precommit_certificate(
            self.votes, self.public, expected_validator_set_epoch=3,
            height=2, round_number=0, block_hash="d" * 64,
            parent_hash="e" * 64,
        )
        self.assertTrue(result["valid"])
        self.assertEqual(result["valid_votes"], 3)
        self.assertEqual(result["quorum_required"], 3)
        self.assertEqual(result["status"], "VERIFIED_V4_CERTIFICATE_EVIDENCE_ONLY")
        self.assertFalse(result["unlock_authorized"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_rejects_insufficient_duplicate_wrong_phase_and_target(self):
        with self.assertRaisesRegex(V4CertificateError, "quorum"):
            self.verify(self.votes[:2])
        with self.assertRaisesRegex(V4CertificateError, "duplicate"):
            self.verify([self.votes[0], self.votes[0], self.votes[1]])
        with self.assertRaisesRegex(V4CertificateError, "phase"):
            self.verify(phase="PREVOTE")
        with self.assertRaisesRegex(V4CertificateError, "target"):
            self.verify(parent_hash="f" * 64)
        altered = dict(self.votes[2], parent_hash="f" * 64)
        with self.assertRaisesRegex(V4CertificateError, "target"):
            self.verify([self.votes[0], self.votes[1], altered])

    def test_rejects_oversized_certificate_bad_epoch_and_wrong_protocol(self):
        with self.assertRaisesRegex(V4CertificateError, "more votes"):
            self.verify([*self.votes, *self.votes[:2]])
        with self.assertRaises(V4CertificateError):
            self.verify(expected_validator_set_epoch=4)
        altered = dict(self.votes[2], protocol_version=3)
        with self.assertRaises(V4CertificateError):
            self.verify([self.votes[0], self.votes[1], altered])

    def test_rejects_malformed_identity_and_signature(self):
        altered = dict(self.votes[2], validator_id=[])
        with self.assertRaisesRegex(V4CertificateError, "identity"):
            self.verify([self.votes[0], self.votes[1], altered])
        altered = dict(self.votes[2], signature="AAAA")
        with self.assertRaises(V4CertificateError):
            self.verify([self.votes[0], self.votes[1], altered])


if __name__ == "__main__":
    unittest.main()
