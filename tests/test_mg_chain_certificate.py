import unittest

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_certificate import (
    CertificateError, VOTE_DOMAIN, sign_vote, validator_id, verify_certificate,
)


class CertificateVerifierTests(unittest.TestCase):
    def test_vote_domain_is_null_delimited(self):
        self.assertTrue(VOTE_DOMAIN.endswith(b"\x00"))

    def setUp(self):
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.public = {
            validator_id(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.target = {
            "height": 1, "round_number": 0,
            "block_hash": "a" * 64, "parent_hash": "b" * 64,
        }

    def make_votes(self, count=3):
        return [
            sign_vote(
                key, height=self.target["height"],
                round_number=self.target["round_number"],
                block_hash=self.target["block_hash"],
                parent_hash=self.target["parent_hash"],
            )
            for key in self.keys[:count]
        ]

    def verify(self, votes):
        return verify_certificate(
            votes, self.public, height=self.target["height"],
            round_number=self.target["round_number"],
            block_hash=self.target["block_hash"],
            parent_hash=self.target["parent_hash"],
        )

    def test_three_of_four_votes_meet_quorum_but_do_not_finalize(self):
        result = self.verify(self.make_votes())
        self.assertTrue(result["valid"])
        self.assertEqual(result["quorum_required"], 3)
        self.assertFalse(result["finalized"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_insufficient_votes_rejected(self):
        with self.assertRaisesRegex(CertificateError, "Insufficient"):
            self.verify(self.make_votes(2))

    def test_duplicate_validator_vote_rejected(self):
        votes = self.make_votes(3)
        votes[1] = votes[0]
        with self.assertRaisesRegex(CertificateError, "Duplicate"):
            self.verify(votes)

    def test_vote_for_another_block_rejected(self):
        votes = self.make_votes(3)
        votes[0]["block_hash"] = "c" * 64
        with self.assertRaisesRegex(CertificateError, "does not match"):
            self.verify(votes)

    def test_tampered_signature_rejected(self):
        votes = self.make_votes(3)
        votes[0]["signature"] = "AAAA"
        with self.assertRaisesRegex(CertificateError, "Invalid validator signature"):
            self.verify(votes)

    def test_unconfigured_validator_rejected(self):
        votes = self.make_votes(3)
        votes[0]["validator_id"] = "mgp1-" + "0" * 64
        with self.assertRaisesRegex(CertificateError, "unconfigured"):
            self.verify(votes)

    def test_wrong_key_mapping_rejected(self):
        wrong = dict(self.public)
        first_id = next(iter(wrong))
        wrong[first_id] = SigningKey.generate(curve=NIST256p).get_verifying_key().to_der()
        with self.assertRaisesRegex(CertificateError, "ID/key mismatch"):
            verify_certificate(
                self.make_votes(), wrong, height=1, round_number=0,
                block_hash="a" * 64, parent_hash="b" * 64,
            )

    def test_noncanonical_hash_rejected(self):
        with self.assertRaisesRegex(CertificateError, "lowercase hexadecimal"):
            verify_certificate(
                self.make_votes(), self.public, height=1, round_number=0,
                block_hash="A" * 64, parent_hash="b" * 64,
            )

    def test_vote_count_cannot_exceed_validator_set(self):
        votes = self.make_votes(3) + [self.make_votes(1)[0], self.make_votes(2)[1]]
        with self.assertRaisesRegex(CertificateError, "cannot exceed"):
            self.verify(votes)

    def test_malformed_public_key_rejected(self):
        with self.assertRaisesRegex(CertificateError, "Invalid DER public key"):
            validator_id(b"not-der")

    def test_empty_validator_set_rejected(self):
        with self.assertRaisesRegex(CertificateError, "required"):
            verify_certificate(
                [], {}, height=1, round_number=0,
                block_hash="a" * 64, parent_hash="b" * 64,
            )


if __name__ == "__main__":
    unittest.main()
