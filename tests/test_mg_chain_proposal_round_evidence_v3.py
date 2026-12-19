import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import create_vote_v3, validator_id_v3
from mg_chain_round_change_v3 import create_round_change_v3
from mg_chain_proposal_round_evidence_v3 import (
    V3ProposalRoundEvidenceError, verify_v3_proposal_round_evidence,
)


class V3ProposalRoundEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                     for i in range(1, 5)]
        self.public = {
            validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der() for key in self.keys
        }
        self.lock_votes = [
            create_vote_v3(
                key, self.public, validator_set_epoch=7, height=12,
                round_number=1, phase="PREVOTE",
                block_hash="a" * 64, parent_hash="b" * 64,
            ) for key in self.keys[:3]
        ]

    def change(self, key, *, locked=True, block="a" * 64):
        if not locked:
            return create_round_change_v3(
                key, self.public, validator_set_epoch=7,
                height=12, new_round=2)
        return create_round_change_v3(
            key, self.public, validator_set_epoch=7, height=12,
            new_round=2, locked_round=1, locked_block_hash=block,
            locked_parent_hash="b" * 64, lock_votes=self.lock_votes)

    def verify(self, **kwargs):
        args = dict(
            validator_public_keys=self.public,
            expected_validator_set_epoch=7,
            height=12, round_number=2,
            block_hash="a" * 64, parent_hash="b" * 64,
            round_change_messages=[
                self.change(self.keys[0]), self.change(self.keys[1]),
                self.change(self.keys[2], locked=False),
            ],
        )
        args.update(kwargs)
        return verify_v3_proposal_round_evidence(**args)

    def test_proposal_matching_highest_lock_passes_evidence_check(self):
        result = self.verify()
        self.assertTrue(result["valid"])
        self.assertEqual(result["lock_binding"], "MATCHES_HIGHEST_LOCK")
        self.assertFalse(result["proposal_authorized"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])

    def test_proposal_conflicting_with_highest_lock_is_rejected(self):
        with self.assertRaisesRegex(V3ProposalRoundEvidenceError, "conflicts"):
            self.verify(block_hash="c" * 64)

    def test_parent_mismatch_is_rejected(self):
        with self.assertRaisesRegex(V3ProposalRoundEvidenceError, "conflicts"):
            self.verify(parent_hash="c" * 64)

    def test_nonzero_round_requires_round_change_quorum(self):
        with self.assertRaisesRegex(V3ProposalRoundEvidenceError, "certificate"):
            self.verify(round_change_messages=[])

    def test_round_zero_needs_no_round_change_certificate(self):
        result = self.verify(round_number=0, round_change_messages=None)
        self.assertTrue(result["valid"])
        self.assertEqual(result["lock_binding"], "NO_PRIOR_ROUND")

    def test_round_zero_rejects_spurious_round_change_certificate(self):
        with self.assertRaisesRegex(V3ProposalRoundEvidenceError, "Round-zero"):
            self.verify(round_number=0)

    def test_nonzero_round_with_no_reported_lock_passes_evidence_only(self):
        messages = [self.change(key, locked=False) for key in self.keys[:3]]
        result = self.verify(round_change_messages=messages)
        self.assertEqual(result["lock_binding"], "NO_LOCK_IN_QUORUM")
        self.assertIsNone(result["selected_lock"])

    def test_wrong_round_certificate_is_rejected(self):
        with self.assertRaisesRegex(V3ProposalRoundEvidenceError, "certificate"):
            self.verify(round_change_messages=[
                create_round_change_v3(
                    key, self.public, validator_set_epoch=7,
                    height=12, new_round=3)
                for key in self.keys[:3]
            ])


if __name__ == "__main__":
    unittest.main()
