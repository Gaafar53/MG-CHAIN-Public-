import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import validator_id_v3, validator_set_hash_v3
from mg_chain_validator_transition_v3 import (
    DOMAIN, V3ValidatorTransitionError,
    build_validator_set_transition_v3,
    sign_validator_set_transition_v3,
    verify_validator_set_transition_v3,
)


class V3ValidatorSetTransitionEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.old_keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                         for i in range(1, 5)]
        self.new_keys = [SigningKey.from_secret_exponent(i + 20, curve=NIST256p)
                         for i in range(1, 5)]
        self.old = {
            validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der() for key in self.old_keys
        }
        self.new = {
            validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der() for key in self.new_keys
        }
        self.transition = build_validator_set_transition_v3(
            self.old, self.new, current_epoch=4, activation_height=100)
        self.signatures = [
            sign_validator_set_transition_v3(key, self.transition, self.old)
            for key in self.old_keys[:3]
        ]
        self.expected_hash = validator_set_hash_v3(4, self.old)

    def verify(self, transition=None, signatures=None, **overrides):
        args = {
            "expected_current_epoch": 4,
            "expected_current_validator_set_hash": self.expected_hash,
        }
        args.update(overrides)
        return verify_validator_set_transition_v3(
            self.transition if transition is None else transition,
            self.signatures if signatures is None else signatures,
            self.old, **args)

    def test_transition_domain_separator_is_null_terminated(self):
        self.assertTrue(DOMAIN.endswith(bytes((0,))))

    def test_old_set_quorum_verifies_transition_without_activation(self):
        result = self.verify()
        self.assertTrue(result["valid"])
        self.assertEqual(result["next_epoch"], 5)
        self.assertEqual(result["valid_signatures"], 3)
        self.assertFalse(result["approved_for_activation"])
        self.assertFalse(result["activated"])
        self.assertFalse(result["active_validator_set_changed"])

    def test_rejects_insufficient_quorum(self):
        with self.assertRaisesRegex(V3ValidatorTransitionError, "quorum"):
            self.verify(signatures=self.signatures[:2])

    def test_rejects_duplicate_signer(self):
        with self.assertRaisesRegex(V3ValidatorTransitionError, "Duplicate"):
            self.verify(signatures=[self.signatures[0], self.signatures[0],
                                    self.signatures[2]])

    def test_rejects_stale_or_skipped_epoch(self):
        with self.assertRaisesRegex(V3ValidatorTransitionError, "epoch"):
            self.verify(expected_current_epoch=3)
        changed = dict(self.transition)
        changed["next_epoch"] = 6
        with self.assertRaisesRegex(V3ValidatorTransitionError, "epoch"):
            self.verify(transition=changed)

    def test_rejects_wrong_trusted_previous_set_hash(self):
        with self.assertRaisesRegex(V3ValidatorTransitionError, "hash"):
            self.verify(expected_current_validator_set_hash="f" * 64)

    def test_rejects_tampered_next_set(self):
        changed = dict(self.transition)
        changed["next_validators"] = dict(changed["next_validators"])
        changed["next_validators"].pop(next(iter(changed["next_validators"])))
        with self.assertRaises(V3ValidatorTransitionError):
            self.verify(transition=changed)

    def test_rejects_invalid_signature(self):
        changed = [dict(item) for item in self.signatures]
        changed[-1]["signature"] = "AAAA"
        with self.assertRaisesRegex(V3ValidatorTransitionError, "signature"):
            self.verify(signatures=changed)

    def test_rejects_oversized_transition_signature(self):
        changed = [dict(item) for item in self.signatures]
        changed[0]["signature"] = "A" * 129
        with self.assertRaisesRegex(V3ValidatorTransitionError, "oversized"):
            self.verify(signatures=changed)

    def test_rejects_non_string_transition_signature(self):
        changed = [dict(item) for item in self.signatures]
        changed[0]["signature"] = ["not", "base64"]
        with self.assertRaisesRegex(V3ValidatorTransitionError, "oversized"):
            self.verify(signatures=changed)

    def test_rejects_signer_not_in_previous_set(self):
        outsider = SigningKey.from_secret_exponent(99, curve=NIST256p)
        with self.assertRaisesRegex(V3ValidatorTransitionError, "current validator"):
            sign_validator_set_transition_v3(
                outsider, self.transition, self.old)

    def test_rejects_non_sequential_epoch_at_build_time(self):
        with self.assertRaises(V3ValidatorTransitionError):
            build_validator_set_transition_v3(
                self.old, self.new, current_epoch=-1, activation_height=100)


if __name__ == "__main__":
    unittest.main()
