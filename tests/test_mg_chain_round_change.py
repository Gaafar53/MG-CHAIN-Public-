import hashlib
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus import ValidatorSet
from mg_chain_round_change import (
    RoundChangeError, sign_round_change, verify_round_change,
    verify_round_change_certificate, RoundChangeJournal,
)


class RoundChangeTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + hashlib.sha256(k.get_verifying_key().to_der()).hexdigest():
            k.get_verifying_key().to_der() for k in self.keys
        }
        self.validators = ValidatorSet(public)
        self.a = "a" * 64
        self.parent = "c" * 64

    def certificate(self, height=7, new_round=1):
        return [
            sign_round_change(
                key, height=height, new_round=new_round,
                lock={"round": 0, "block_hash": self.a,
                      "parent_hash": self.parent},
            )
            for key in self.keys[:3]
        ]

    def test_signed_message_verifies_and_binds_fields(self):
        message = sign_round_change(self.keys[0], height=7, new_round=2)
        public = self.keys[0].get_verifying_key().to_der()
        self.assertTrue(verify_round_change(message, public)["valid"])
        altered = dict(message, new_round=3)
        with self.assertRaises(RoundChangeError):
            verify_round_change(altered, public)

    def test_quorum_certificate_is_evidence_only(self):
        result = verify_round_change_certificate(
            self.certificate(), self.validators, height=7, new_round=1)
        self.assertTrue(result["valid"])
        self.assertEqual(result["signer_count"], 3)
        self.assertFalse(result["unlocked"])
        self.assertEqual(result["status"],
                         "VERIFIED_ROUND_CHANGE_CERTIFICATE_ONLY")

    def test_duplicate_signer_cannot_inflate_quorum(self):
        messages = self.certificate()
        with self.assertRaisesRegex(RoundChangeError, "Duplicate"):
            verify_round_change_certificate(
                [messages[0], messages[1], messages[0]],
                self.validators, height=7, new_round=1)

    def test_insufficient_quorum_rejected(self):
        with self.assertRaisesRegex(RoundChangeError, "quorum"):
            verify_round_change_certificate(
                self.certificate()[:2], self.validators,
                height=7, new_round=1)

    def test_wrong_height_or_round_rejected(self):
        messages = self.certificate()
        with self.assertRaisesRegex(RoundChangeError, "target mismatch"):
            verify_round_change_certificate(
                messages, self.validators, height=8, new_round=1)
        with self.assertRaisesRegex(RoundChangeError, "target mismatch"):
            verify_round_change_certificate(
                messages, self.validators, height=7, new_round=2)

    def test_invalid_signature_and_unknown_validator_rejected(self):
        messages = self.certificate()
        bad = dict(messages[0], signature="AAAA")
        with self.assertRaisesRegex(RoundChangeError, "Invalid or unknown"):
            verify_round_change_certificate(
                [bad, messages[1], messages[2]],
                self.validators, height=7, new_round=1)
        outsider = SigningKey.generate(curve=NIST256p)
        unknown = sign_round_change(outsider, height=7, new_round=1)
        with self.assertRaisesRegex(RoundChangeError, "Invalid or unknown"):
            verify_round_change_certificate(
                [messages[0], messages[1], unknown],
                self.validators, height=7, new_round=1)

    def test_lock_report_must_be_well_formed_and_older_than_new_round(self):
        with self.assertRaises(RoundChangeError):
            sign_round_change(
                self.keys[0], height=7, new_round=1,
                lock={"round": 1, "block_hash": self.a,
                      "parent_hash": self.parent})
        with self.assertRaises(RoundChangeError):
            sign_round_change(
                self.keys[0], height=7, new_round=2,
                lock={"round": 0, "block_hash": "BAD",
                      "parent_hash": self.parent})



    def test_round_change_journal_is_idempotent_after_restart(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "round-change.sqlite")
            first = RoundChangeJournal(path).sign_once(
                self.keys[0], height=12, new_round=3)
            second = RoundChangeJournal(path).sign_once(
                self.keys[0], height=12, new_round=3)
            self.assertEqual(first, second)
            self.assertTrue(verify_round_change(
                second, self.keys[0].get_verifying_key().to_der())["valid"])

    def test_round_change_journal_refuses_conflicting_lock_report(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            journal = RoundChangeJournal(
                str(Path(tmp) / "round-change.sqlite"))
            journal.sign_once(
                self.keys[0], height=13, new_round=4,
                lock={"round": 1, "block_hash": self.a,
                      "parent_hash": self.parent})
            with self.assertRaisesRegex(RoundChangeError, "Conflicting"):
                journal.sign_once(
                    self.keys[0], height=13, new_round=4,
                    lock={"round": 2, "block_hash": "b" * 64,
                          "parent_hash": self.parent})


    def test_round_change_journal_rejects_stale_destination(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            journal = RoundChangeJournal(
                str(Path(tmp) / "round-change.sqlite"))
            journal.sign_once(self.keys[0], height=14, new_round=5)
            with self.assertRaisesRegex(RoundChangeError, "Stale"):
                journal.sign_once(self.keys[0], height=14, new_round=3)

if __name__ == "__main__":
    unittest.main()
