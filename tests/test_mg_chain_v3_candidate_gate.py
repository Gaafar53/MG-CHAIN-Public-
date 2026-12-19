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
from mg_chain_validator_transition_journal_v3 import V3ValidatorTransitionJournal
from mg_chain_genesis_v3 import build_genesis_manifest_v3, genesis_state_v3
from mg_chain_block_v3 import build_block_v3
from mg_chain_v3_candidate_gate import (
    V3CandidateGateError, verify_v3_candidate_gate,
)
from mg_chain_v3_execution import build_transfer_v3


class V3CandidateGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.journal = V3ValidatorTransitionJournal(
            os.path.join(self.temp.name, "transitions.sqlite3"))
        self.old_keys = [SigningKey.from_secret_exponent(i + 10, curve=NIST256p)
                         for i in range(1, 5)]
        self.new_keys = [SigningKey.from_secret_exponent(i + 30, curve=NIST256p)
                         for i in range(1, 5)]
        self.old = self.key_map(self.old_keys)
        self.new = self.key_map(self.new_keys)
        self.anchor = {
            "trusted_initial_epoch": 3,
            "trusted_initial_validator_public_keys": self.old,
            "expected_initial_validator_set_hash": validator_set_hash_v3(3, self.old),
        }
        transition = build_validator_set_transition_v3(
            self.old, self.new, current_epoch=3, activation_height=100)
        signatures = [sign_validator_set_transition_v3(
            key, transition, self.old) for key in self.old_keys[:3]]
        self.journal.append_transition(transition, signatures, **self.anchor)
        self.history_pin = self.journal.verify_history(
            **self.anchor)["history_head_hash"]

        genesis_keys = {}
        for i in range(1, 5):
            key = SigningKey.from_secret_exponent(i, curve=NIST256p)
            der = key.get_verifying_key().to_der()
            genesis_keys[validator_id_v3(der)] = der
        manifest = build_genesis_manifest_v3(
            total_supply="1000",
            allocations={"mg3-test-alice": "900", "mg3-test-bob": "100"},
            validator_public_keys=genesis_keys)
        self.parent_state = genesis_state_v3(manifest)
        self.parent_hash = "a" * 64
        tx = build_transfer_v3(sender="mg3-test-alice",
                               recipient="mg3-test-bob", amount="10", nonce="1")
        self.block = build_block_v3(
            parent_state=self.parent_state, height=100, round_number=0,
            parent_hash=self.parent_hash, proposer_id="mgp1-" + "1" * 64,
            transactions=[tx])["block"]

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def key_map(keys):
        return {validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der() for key in keys}

    def votes(self, phase):
        return [create_vote_v3(
            key, self.new, validator_set_epoch=4, height=100,
            round_number=0, phase=phase, block_hash=self.block["block_hash"],
            parent_hash=self.parent_hash) for key in self.new_keys[:3]]

    def verify(self, precommits=None):
        return verify_v3_candidate_gate(
            self.block, self.parent_state, expected_height=100,
            expected_parent_hash=self.parent_hash,
            transition_journal=self.journal,
            prevote_votes=self.votes("PREVOTE"),
            precommit_votes=self.votes("PRECOMMIT") if precommits is None else precommits,
            **self.anchor, expected_history_head_hash=self.history_pin)

    def test_execution_and_matching_quorums_are_joined(self):
        result = self.verify()
        self.assertTrue(result["valid"])
        self.assertEqual(result["block_hash"], self.block["block_hash"])
        self.assertEqual(result["consensus_evidence"]["validator_set_epoch"], 4)
        self.assertFalse(result["proposal_authorized"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])

    def test_rejects_phase_votes_for_another_block(self):
        wrong = [create_vote_v3(
            key, self.new, validator_set_epoch=4, height=100,
            round_number=0, phase="PRECOMMIT", block_hash="c" * 64,
            parent_hash=self.parent_hash) for key in self.new_keys[:3]]
        with self.assertRaises(V3CandidateGateError):
            self.verify(precommits=wrong)

    def test_rejects_missing_external_transition_history_pin(self):
        with self.assertRaises(V3CandidateGateError):
            verify_v3_candidate_gate(
                self.block, self.parent_state, expected_height=100,
                expected_parent_hash=self.parent_hash,
                transition_journal=self.journal,
                prevote_votes=self.votes("PREVOTE"),
                precommit_votes=self.votes("PRECOMMIT"),
                **self.anchor, expected_history_head_hash=None)


if __name__ == "__main__":
    unittest.main()
