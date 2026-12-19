import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import create_vote_v3, validator_id_v3
from mg_chain_round_change_v3 import DOMAIN
from mg_chain_round_change_v3 import (
    V3RoundChangeError, create_round_change_v3,
    verify_round_change_certificate_v3,
)


class V3RoundChangeEvidenceTests(unittest.TestCase):
    def test_domain_separator_is_null_terminated(self):
        self.assertEqual(DOMAIN, b"MG-CHAIN-ROUND-CHANGE-v3\x00")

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

    def unlocked(self, key):
        return create_round_change_v3(
            key, self.public, validator_set_epoch=7,
            height=12, new_round=2,
        )

    def locked(self, key, block="a" * 64):
        return create_round_change_v3(
            key, self.public, validator_set_epoch=7, height=12,
            new_round=2, locked_round=1, locked_block_hash=block,
            locked_parent_hash="b" * 64, lock_votes=self.lock_votes,
        )

    def verify(self, messages, **kwargs):
        args = dict(expected_validator_set_epoch=7,
                    expected_height=12, expected_new_round=2)
        args.update(kwargs)
        return verify_round_change_certificate_v3(
            messages, self.public, **args)

    def test_quorum_selects_highest_verified_lock(self):
        result = self.verify([
            self.locked(self.keys[0]), self.locked(self.keys[1]),
            self.unlocked(self.keys[2]),
        ])
        self.assertEqual(result["selected_lock"], {
            "locked_round": 1, "block_hash": "a" * 64,
            "parent_hash": "b" * 64})
        self.assertFalse(result["proposal_authorized"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])

    def test_quorum_without_locks_returns_no_lock(self):
        result = self.verify([self.unlocked(k) for k in self.keys[:3]])
        self.assertIsNone(result["selected_lock"])

    def test_rejects_insufficient_quorum(self):
        with self.assertRaisesRegex(V3RoundChangeError, "quorum"):
            self.verify([self.unlocked(k) for k in self.keys[:2]])

    def test_rejects_duplicate_signer(self):
        with self.assertRaisesRegex(V3RoundChangeError, "Duplicate"):
            self.verify([self.unlocked(self.keys[0]),
                         self.unlocked(self.keys[0]),
                         self.unlocked(self.keys[1])])

    def test_rejects_tampered_lock_certificate(self):
        altered = self.locked(self.keys[0])
        altered["lock_votes"] = self.lock_votes[:2]
        # The signed envelope is now invalid as well; either check must fail closed.
        with self.assertRaises(V3RoundChangeError):
            self.verify([altered, self.locked(self.keys[1]),
                         self.unlocked(self.keys[2])])

    def test_rejects_conflicting_locks_at_same_highest_round(self):
        other_votes = [
            create_vote_v3(
                key, self.public, validator_set_epoch=7, height=12,
                round_number=1, phase="PREVOTE",
                block_hash="c" * 64, parent_hash="b" * 64,
            ) for key in self.keys[:3]
        ]
        conflict = create_round_change_v3(
            self.keys[1], self.public, validator_set_epoch=7, height=12,
            new_round=2, locked_round=1, locked_block_hash="c" * 64,
            locked_parent_hash="b" * 64, lock_votes=other_votes,
        )
        with self.assertRaisesRegex(V3RoundChangeError, "Conflicting locks"):
            self.verify([self.locked(self.keys[0]), conflict,
                         self.unlocked(self.keys[2])])

    def test_rejects_round_change_replay_to_another_round(self):
        with self.assertRaisesRegex(V3RoundChangeError, "target round"):
            self.verify([self.unlocked(k) for k in self.keys[:3]],
                        expected_new_round=3)

    def test_rejects_locked_round_not_before_new_round(self):
        with self.assertRaisesRegex(V3RoundChangeError, "Locked round"):
            create_round_change_v3(
                self.keys[0], self.public, validator_set_epoch=7,
                height=12, new_round=2, locked_round=2,
                locked_block_hash="a" * 64, locked_parent_hash="b" * 64,
                lock_votes=self.lock_votes,
            )


if __name__ == "__main__":
    unittest.main()
