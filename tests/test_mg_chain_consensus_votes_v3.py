import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import (
    V3VoteError, create_vote_v3, validator_id_v3,
    validator_set_hash_v3, verify_vote_v3,
)


class V3ValidatorSetBoundVoteTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                     for i in range(1, 5)]
        self.public = {
            validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.vote = create_vote_v3(
            self.keys[0], self.public, validator_set_epoch=7,
            height=12, round_number=0, phase="PREVOTE",
            block_hash="a" * 64, parent_hash="b" * 64,
        )

    def test_vote_is_bound_to_epoch_and_canonical_set_hash(self):
        self.assertEqual(self.vote["protocol_version"], 3)
        self.assertEqual(self.vote["validator_set_epoch"], 7)
        self.assertEqual(self.vote["validator_set_hash"],
                         validator_set_hash_v3(7, self.public))
        self.assertTrue(verify_vote_v3(
            self.vote, self.public, expected_validator_set_epoch=7))

    def test_rejects_wrong_epoch(self):
        with self.assertRaisesRegex(V3VoteError, "epoch"):
            verify_vote_v3(self.vote, self.public,
                           expected_validator_set_epoch=8)

    def test_rejects_mutated_validator_set_hash(self):
        altered = dict(self.vote)
        altered["validator_set_hash"] = "c" * 64
        with self.assertRaisesRegex(V3VoteError, "hash"):
            verify_vote_v3(altered, self.public,
                           expected_validator_set_epoch=7)

    def test_rejects_changed_validator_key_set(self):
        changed = dict(self.public)
        changed.pop(next(iter(changed)))
        replacement = SigningKey.from_secret_exponent(99, curve=NIST256p)
        changed[validator_id_v3(replacement.get_verifying_key().to_der())] = (
            replacement.get_verifying_key().to_der())
        with self.assertRaises(V3VoteError):
            verify_vote_v3(self.vote, changed,
                           expected_validator_set_epoch=7)

    def test_rejects_duplicate_public_key_under_another_identity(self):
        duplicated = dict(self.public)
        original = next(iter(duplicated))
        duplicated["mgp1-" + "0" * 64] = duplicated[original]
        with self.assertRaisesRegex(V3VoteError, "identity"):
            validator_set_hash_v3(7, duplicated)

    def test_rejects_unhashable_vote_phase_with_protocol_error(self):
        with self.assertRaisesRegex(V3VoteError, "phase"):
            create_vote_v3(
                self.keys[0], self.public, validator_set_epoch=7,
                height=12, round_number=0, phase=[],
                block_hash="a" * 64, parent_hash="b" * 64,
            )

    def test_rejects_non_string_validator_identity_with_protocol_error(self):
        altered = dict(self.vote)
        altered["validator_id"] = []
        with self.assertRaisesRegex(V3VoteError, "identity"):
            verify_vote_v3(altered, self.public,
                           expected_validator_set_epoch=7)

    def test_rejects_non_string_signature_with_protocol_error(self):
        altered = dict(self.vote)
        altered["signature"] = b"not-a-json-string"
        with self.assertRaisesRegex(V3VoteError, "signature"):
            verify_vote_v3(altered, self.public,
                           expected_validator_set_epoch=7)

    def test_rejects_oversized_signature_before_base64_decode(self):
        altered = dict(self.vote)
        altered["signature"] = "A" * 129
        with self.assertRaisesRegex(V3VoteError, "bounded base64"):
            verify_vote_v3(altered, self.public,
                           expected_validator_set_epoch=7)

    def test_rejects_non_member_signer(self):
        outsider = SigningKey.from_secret_exponent(88, curve=NIST256p)
        with self.assertRaisesRegex(V3VoteError, "active validator set"):
            create_vote_v3(
                outsider, self.public, validator_set_epoch=7,
                height=12, round_number=0, phase="PREVOTE",
                block_hash="a" * 64, parent_hash="b" * 64,
            )


if __name__ == "__main__":
    unittest.main()
