import os
import tempfile
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import validator_id_v3, validator_set_hash_v3
from mg_chain_validator_transition_v3 import (
    build_validator_set_transition_v3, sign_validator_set_transition_v3,
)
from mg_chain_validator_transition_journal_v3 import (
    V3ValidatorTransitionJournal,
)
from mg_chain_validator_transition_recovery_v3 import (
    V3TransitionRecoveryError, project_validator_set_for_height,
)


class V3TransitionRecoveryProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.journal = V3ValidatorTransitionJournal(
            os.path.join(self.temp.name, "transitions.sqlite"))
        self.old_keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                         for i in range(1, 5)]
        self.new_keys = [SigningKey.from_secret_exponent(i + 20, curve=NIST256p)
                         for i in range(1, 5)]
        self.third_keys = [SigningKey.from_secret_exponent(i + 40, curve=NIST256p)
                           for i in range(1, 5)]
        self.old = self.key_map(self.old_keys)
        self.new = self.key_map(self.new_keys)
        self.third = self.key_map(self.third_keys)
        self.anchor_hash = validator_set_hash_v3(4, self.old)
        self.anchor = {
            "trusted_initial_epoch": 4,
            "trusted_initial_validator_public_keys": self.old,
            "expected_initial_validator_set_hash": self.anchor_hash,
        }

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def key_map(keys):
        return {validator_id_v3(k.get_verifying_key().to_der()):
                k.get_verifying_key().to_der() for k in keys}

    def append(self, current, next_set, epoch, activation, signers):
        proposal = build_validator_set_transition_v3(
            current, next_set, current_epoch=epoch,
            activation_height=activation)
        signatures = [sign_validator_set_transition_v3(k, proposal, current)
                      for k in signers[:3]]
        return self.journal.append_transition(
            proposal, signatures, **self.anchor)

    def project(self, height, **kwargs):
        return project_validator_set_for_height(
            self.journal, height=height, **self.anchor, **kwargs)

    def test_activation_boundary_is_inclusive_and_projection_only(self):
        self.append(self.old, self.new, 4, 100, self.old_keys)
        before = self.project(99)
        at = self.project(100)
        after = self.project(101)
        self.assertEqual(before["validator_set_epoch"], 4)
        self.assertEqual(before["validator_public_keys"], self.old)
        self.assertEqual(at["validator_set_epoch"], 5)
        self.assertEqual(at["validator_public_keys"], self.new)
        self.assertEqual(after["validator_set_hash"], at["validator_set_hash"])
        self.assertFalse(at["activated"])
        self.assertFalse(at["active_consensus_state_changed"])
        self.assertFalse(at["vote_acceptance_rule_defined"])

    def test_each_transition_is_verified_by_preceding_set(self):
        self.append(self.old, self.new, 4, 100, self.old_keys)
        self.append(self.new, self.third, 5, 200, self.new_keys)
        self.assertEqual(self.project(150)["validator_public_keys"], self.new)
        self.assertEqual(self.project(200)["validator_public_keys"], self.third)
        self.assertEqual(self.project(200)["validator_set_epoch"], 6)

    def test_external_head_pin_is_enforced(self):
        result = self.append(self.old, self.new, 4, 100, self.old_keys)
        with self.assertRaisesRegex(V3TransitionRecoveryError, "trusted recovery"):
            self.project(100, expected_history_head_hash="f" * 64)
        self.assertEqual(
            self.project(100, expected_history_head_hash=result["history_head_hash"])
            ["validator_set_epoch"], 5)

    def test_public_verified_history_snapshot_api(self):
        self.append(self.old, self.new, 4, 100, self.old_keys)
        history = self.journal.read_verified_history(**self.anchor)
        self.assertEqual(history["state"]["verified_transitions"], 1)
        self.assertEqual(history["transitions"][0]["next_epoch"], 5)
        decoded = self.journal.decode_next_validator_public_keys(
            history["transitions"][0])
        self.assertEqual(decoded, self.new)

    def test_rejects_invalid_height(self):
        with self.assertRaises(V3TransitionRecoveryError):
            self.project(0)


if __name__ == "__main__":
    unittest.main()
