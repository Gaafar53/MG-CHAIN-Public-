"""Deterministic replay compatibility across independent V3 journal databases.

These are separate local SQLite instances, not networked validator nodes.
"""
import os
import sqlite3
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
    V3TransitionJournalError, V3ValidatorTransitionJournal,
)
from mg_chain_height_bound_certificate_v3 import (
    V3HeightCertificateError, verify_v3_phase_certificate_for_height,
)


class V3IndependentJournalCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_keys = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                         for i in range(1, 5)]
        self.new_keys = [SigningKey.from_secret_exponent(i + 70, curve=NIST256p)
                         for i in range(1, 5)]
        self.old = self.key_map(self.old_keys)
        self.new = self.key_map(self.new_keys)
        self.anchor_hash = validator_set_hash_v3(7, self.old)
        self.trust = {
            "trusted_initial_epoch": 7,
            "trusted_initial_validator_public_keys": self.old,
            "expected_initial_validator_set_hash": self.anchor_hash,
        }
        self.proposal = build_validator_set_transition_v3(
            self.old, self.new, current_epoch=7, activation_height=120)
        self.signatures = [
            sign_validator_set_transition_v3(key, self.proposal, self.old)
            for key in self.old_keys[:3]
        ]
        self.journal_a = self.make_journal("node-a.sqlite")
        self.journal_b = self.make_journal("node-b.sqlite")
        self.appended = self.journal_a.append_transition(
            self.proposal, self.signatures, **self.trust)
        self.journal_b.append_transition(
            self.proposal, self.signatures, **self.trust)

    def tearDown(self):
        self.temp.cleanup()

    def make_journal(self, name):
        return V3ValidatorTransitionJournal(os.path.join(self.temp.name, name))

    @staticmethod
    def key_map(keys):
        return {validator_id_v3(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der() for key in keys}

    def votes(self):
        return [create_vote_v3(
            key, self.new, validator_set_epoch=8, height=120,
            round_number=2, phase="PRECOMMIT",
            block_hash="c" * 64, parent_hash="d" * 64,
        ) for key in self.new_keys[:3]]

    def verify(self, journal, votes, expected_head):
        return verify_v3_phase_certificate_for_height(
            journal, votes, height=120, phase="PRECOMMIT",
            round_number=2, block_hash="c" * 64, parent_hash="d" * 64,
            **self.trust, expected_history_head_hash=expected_head,
        )

    def test_independent_databases_replay_same_set_and_certificate(self):
        head_a = self.journal_a.verify_history(**self.trust)["history_head_hash"]
        head_b = self.journal_b.verify_history(**self.trust)["history_head_hash"]
        self.assertEqual(head_a, head_b)
        self.assertEqual(head_a, self.appended["history_head_hash"])

        votes = self.votes()
        result_a = self.verify(self.journal_a, votes, head_a)
        result_b = self.verify(self.journal_b, votes, head_a)
        self.assertEqual(result_a["validator_set_projection"],
                         result_b["validator_set_projection"])
        self.assertEqual(result_a["certificate"], result_b["certificate"])
        self.assertEqual(result_a["validator_set_projection"]["validator_set_epoch"], 8)
        self.assertEqual(result_a["validator_set_projection"]["validator_set_hash"],
                         validator_set_hash_v3(8, self.new))
        self.assertFalse(result_a["committed"])
        self.assertFalse(result_b["finalized"])

    def test_divergent_valid_journal_fails_external_history_pin(self):
        alternate_keys = [SigningKey.from_secret_exponent(i + 240, curve=NIST256p)
                          for i in range(1, 5)]
        alternate = self.key_map(alternate_keys)
        divergent = self.make_journal("node-divergent.sqlite")
        proposal = build_validator_set_transition_v3(
            self.old, alternate, current_epoch=7, activation_height=120)
        signatures = [
            sign_validator_set_transition_v3(key, proposal, self.old)
            for key in self.old_keys[:3]
        ]
        divergent.append_transition(proposal, signatures, **self.trust)
        divergent_head = divergent.verify_history(**self.trust)["history_head_hash"]
        self.assertNotEqual(divergent_head, self.appended["history_head_hash"])
        with self.assertRaises(V3HeightCertificateError):
            self.verify(divergent, self.votes(), self.appended["history_head_hash"])

    def test_duplicate_transition_append_is_rejected_without_history_change(self):
        before = self.journal_a.verify_history(**self.trust)["history_head_hash"]
        with self.assertRaises(V3TransitionJournalError):
            self.journal_a.append_transition(
                self.proposal, self.signatures, **self.trust,
                expected_history_head_hash=before)
        after = self.journal_a.verify_history(**self.trust)["history_head_hash"]
        self.assertEqual(before, after)

    def test_missing_transition_fails_external_history_pin(self):
        missing = self.make_journal("node-missing.sqlite")
        with self.assertRaises(V3HeightCertificateError):
            self.verify(missing, self.votes(), self.appended["history_head_hash"])

    def test_tampered_independent_copy_fails_closed(self):
        path = os.path.join(self.temp.name, "node-b.sqlite")
        db = sqlite3.connect(path)
        row = db.execute(
            "SELECT epoch, transition_json FROM v3_validator_transitions"
        ).fetchone()
        import json
        transition = json.loads(row[1])
        transition["activation_height"] = 121
        db.execute(
            "UPDATE v3_validator_transitions SET transition_json=? WHERE epoch=?",
            (json.dumps(transition).encode("ascii"), row[0]),
        )
        db.commit()
        db.close()
        with self.assertRaises(V3HeightCertificateError):
            self.verify(self.journal_b, self.votes(),
                        self.appended["history_head_hash"])


    def test_two_sequential_transitions_replay_with_height_boundaries(self):
        first_head = self.journal_a.verify_history(**self.trust)["history_head_hash"]
        newer_keys = [SigningKey.from_secret_exponent(i + 140, curve=NIST256p)
                      for i in range(1, 5)]
        newer = self.key_map(newer_keys)
        proposal2 = build_validator_set_transition_v3(
            self.new, newer, current_epoch=8, activation_height=150)
        signatures2 = [
            sign_validator_set_transition_v3(key, proposal2, self.new)
            for key in self.new_keys[:3]
        ]
        appended_a = self.journal_a.append_transition(
            proposal2, signatures2, **self.trust,
            expected_history_head_hash=first_head)
        appended_b = self.journal_b.append_transition(
            proposal2, signatures2, **self.trust,
            expected_history_head_hash=first_head)
        self.assertEqual(appended_a["history_head_hash"],
                         appended_b["history_head_hash"])

        final_head = appended_a["history_head_hash"]
        votes = [create_vote_v3(
            key, newer, validator_set_epoch=9, height=150,
            round_number=3, phase="PRECOMMIT",
            block_hash="e" * 64, parent_hash="f" * 64,
        ) for key in newer_keys[:3]]

        results = [
            verify_v3_phase_certificate_for_height(
                journal, votes, height=150, phase="PRECOMMIT",
                round_number=3, block_hash="e" * 64, parent_hash="f" * 64,
                **self.trust, expected_history_head_hash=final_head,
            )
            for journal in (self.journal_a, self.journal_b)
        ]
        for result in results:
            projection = result["validator_set_projection"]
            self.assertEqual(projection["validator_set_epoch"], 9)
            self.assertEqual(projection["validator_set_hash"],
                             validator_set_hash_v3(9, newer))
            self.assertEqual(projection["applied_transition_count"], 2)
            self.assertFalse(result["activated"])
            self.assertFalse(result["committed"])
        self.assertEqual(results[0]["certificate"], results[1]["certificate"])

        # The earlier set remains the height projection immediately before
        # the second activation boundary.
        from mg_chain_validator_transition_recovery_v3 import project_validator_set_for_height
        before = project_validator_set_for_height(
            self.journal_a, height=149, **self.trust,
            expected_history_head_hash=final_head)
        self.assertEqual(before["validator_set_epoch"], 8)
        self.assertEqual(before["applied_transition_count"], 1)


    def test_malformed_json_shape_fails_closed_with_domain_error(self):
        path = os.path.join(self.temp.name, "node-a.sqlite")
        db = sqlite3.connect(path)
        db.execute(
            "UPDATE v3_validator_transitions SET transition_json=? WHERE epoch=?",
            (b'[]', 8),
        )
        db.commit()
        db.close()
        with self.assertRaises(V3TransitionJournalError):
            self.journal_a.verify_history(
                **self.trust,
                expected_history_head_hash=self.appended["history_head_hash"],
            )

    def test_malformed_signature_json_shape_fails_closed(self):
        path = os.path.join(self.temp.name, "node-a.sqlite")
        db = sqlite3.connect(path)
        db.execute(
            "UPDATE v3_validator_transitions SET signatures_json=? WHERE epoch=?",
            (b'{}', 8),
        )
        db.commit()
        db.close()
        with self.assertRaises(V3TransitionJournalError):
            self.journal_a.verify_history(
                **self.trust,
                expected_history_head_hash=self.appended["history_head_hash"],
            )

    def test_malformed_signature_json_fails_closed(self):
        path = os.path.join(self.temp.name, "node-a.sqlite")
        db = sqlite3.connect(path)
        db.execute(
            "UPDATE v3_validator_transitions SET signatures_json=? WHERE epoch=?",
            (b'{invalid', 8),
        )
        db.commit()
        db.close()
        with self.assertRaises(V3TransitionJournalError):
            self.journal_a.verify_history(
                **self.trust,
                expected_history_head_hash=self.appended["history_head_hash"],
            )

    def test_reopened_independent_journals_preserve_verified_head(self):
        head = self.appended["history_head_hash"]
        reopened_a = self.make_journal("node-a.sqlite")
        reopened_b = self.make_journal("node-b.sqlite")
        state_a = reopened_a.verify_history(**self.trust, expected_history_head_hash=head)
        state_b = reopened_b.verify_history(**self.trust, expected_history_head_hash=head)
        self.assertEqual(state_a["history_head_hash"], state_b["history_head_hash"])
        self.assertEqual(state_a["current_validator_set_hash"],
                         state_b["current_validator_set_hash"])
        self.assertFalse(state_a["activated"])
        self.assertFalse(state_b["active_validator_set_changed"])


if __name__ == "__main__":
    unittest.main()
