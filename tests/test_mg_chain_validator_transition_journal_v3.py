import json
import os
import sqlite3
import tempfile
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import validator_id_v3, validator_set_hash_v3
from mg_chain_validator_transition_v3 import (
    build_validator_set_transition_v3, sign_validator_set_transition_v3,
)
from mg_chain_validator_transition_journal_v3 import (
    MAX_RECORD_BYTES, V3TransitionJournalError, V3ValidatorTransitionJournal,
)


class V3ValidatorTransitionJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "epochs.sqlite")
        self.old_keys = [SigningKey.from_secret_exponent(i, curve=NIST256p) for i in range(1, 5)]
        self.new_keys = [SigningKey.from_secret_exponent(i + 20, curve=NIST256p) for i in range(1, 5)]
        self.third_keys = [SigningKey.from_secret_exponent(i + 40, curve=NIST256p) for i in range(1, 5)]
        self.old = self.key_map(self.old_keys)
        self.new = self.key_map(self.new_keys)
        self.third = self.key_map(self.third_keys)
        self.anchor_hash = validator_set_hash_v3(4, self.old)
        self.journal = V3ValidatorTransitionJournal(self.path)

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def key_map(keys):
        return {validator_id_v3(k.get_verifying_key().to_der()): k.get_verifying_key().to_der() for k in keys}

    def signed_transition(self, current, next_keys, epoch, height, signer_keys):
        proposal = build_validator_set_transition_v3(
            current, next_keys, current_epoch=epoch, activation_height=height)
        signatures = [sign_validator_set_transition_v3(k, proposal, current) for k in signer_keys[:3]]
        return proposal, signatures

    def anchor(self):
        return {
            "trusted_initial_epoch": 4,
            "trusted_initial_validator_public_keys": self.old,
            "expected_initial_validator_set_hash": self.anchor_hash,
        }

    def test_append_restart_and_verify_sequential_history(self):
        first, sig1 = self.signed_transition(self.old, self.new, 4, 100, self.old_keys)
        result = self.journal.append_transition(first, sig1, **self.anchor())
        self.assertFalse(result["activated"])
        second, sig2 = self.signed_transition(self.new, self.third, 5, 200, self.new_keys)
        self.journal.append_transition(second, sig2, **self.anchor())
        reopened = V3ValidatorTransitionJournal(self.path)
        state = reopened.verify_history(**self.anchor())
        self.assertEqual(state["verified_transitions"], 2)
        self.assertEqual(state["current_epoch"], 6)
        self.assertEqual(state["last_activation_height"], 200)
        self.assertFalse(state["active_validator_set_changed"])

    def test_rejects_oversized_persisted_record_before_json_decode(self):
        first, sig1 = self.signed_transition(self.old, self.new, 4, 100, self.old_keys)
        self.journal.append_transition(first, sig1, **self.anchor())
        db = sqlite3.connect(self.path)
        db.execute(
            "UPDATE v3_validator_transitions SET transition_json=? WHERE epoch=?",
            (b" " * (MAX_RECORD_BYTES + 1), 5),
        )
        db.commit()
        db.close()
        with self.assertRaisesRegex(V3TransitionJournalError, "size limit"):
            self.journal.verify_history(**self.anchor())

    def test_external_head_pin_detects_rollback(self):
        first, sig1 = self.signed_transition(self.old, self.new, 4, 100, self.old_keys)
        first_result = self.journal.append_transition(first, sig1, **self.anchor())
        second, sig2 = self.signed_transition(self.new, self.third, 5, 200, self.new_keys)
        self.journal.append_transition(second, sig2, **self.anchor())
        with self.assertRaisesRegex(V3TransitionJournalError, "externally pinned"):
            self.journal.verify_history(
                **self.anchor(), expected_history_head_hash=first_result["history_head_hash"])

    def test_rejects_non_increasing_activation_height(self):
        first, sig1 = self.signed_transition(self.old, self.new, 4, 100, self.old_keys)
        self.journal.append_transition(first, sig1, **self.anchor())
        second, sig2 = self.signed_transition(self.new, self.third, 5, 100, self.new_keys)
        with self.assertRaisesRegex(V3TransitionJournalError, "heights"):
            self.journal.append_transition(second, sig2, **self.anchor())

    def test_rejects_wrong_initial_validator_set_anchor(self):
        with self.assertRaisesRegex(V3TransitionJournalError, "anchor hash"):
            self.journal.verify_history(
                trusted_initial_epoch=4,
                trusted_initial_validator_public_keys=self.old,
                expected_initial_validator_set_hash="f" * 64)

    def test_detects_record_tampering(self):
        first, sig1 = self.signed_transition(self.old, self.new, 4, 100, self.old_keys)
        self.journal.append_transition(first, sig1, **self.anchor())
        db = sqlite3.connect(self.path)
        row = db.execute("SELECT epoch, transition_json FROM v3_validator_transitions").fetchone()
        changed = json.loads(row[1])
        changed["activation_height"] = 101
        db.execute("UPDATE v3_validator_transitions SET transition_json=? WHERE epoch=?",
                   (json.dumps(changed).encode("ascii"), row[0]))
        db.commit()
        db.close()
        with self.assertRaisesRegex(V3TransitionJournalError, "record hash"):
            self.journal.verify_history(**self.anchor())


if __name__ == "__main__":
    unittest.main()
