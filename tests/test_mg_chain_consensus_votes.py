import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_consensus_votes import (
    PhaseVoteError, PhaseVoteJournal, verify_phase_vote,
)


class PhaseVoteJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "votes.sqlite")
        self.key = SigningKey.generate(curve=NIST256p)
        self.public_der = self.key.get_verifying_key().to_der()
        self.a = "a" * 64
        self.b = "b" * 64
        self.parent = "c" * 64

    def tearDown(self):
        self.temp.cleanup()

    def journal(self):
        return PhaseVoteJournal(self.path)

    def test_phase_is_signed_and_verified(self):
        vote = self.journal().sign_once(
            self.key, height=1, round_number=0, phase="PREVOTE",
            block_hash=self.a, parent_hash=self.parent,
        )
        self.assertTrue(verify_phase_vote(vote, self.public_der)["valid"])
        altered = dict(vote, phase="PRECOMMIT")
        with self.assertRaises(PhaseVoteError):
            verify_phase_vote(altered, self.public_der)

    def test_same_slot_is_idempotent_after_restart(self):
        first = self.journal().sign_once(
            self.key, height=2, round_number=0, phase="PREVOTE",
            block_hash=self.a, parent_hash=self.parent,
        )
        second = PhaseVoteJournal(self.path).sign_once(
            self.key, height=2, round_number=0, phase="PREVOTE",
            block_hash=self.a, parent_hash=self.parent,
        )
        self.assertEqual(first, second)

    def test_conflicting_vote_in_same_slot_is_refused(self):
        journal = self.journal()
        journal.sign_once(self.key, height=3, round_number=0,
                          phase="PREVOTE", block_hash=self.a,
                          parent_hash=self.parent)
        with self.assertRaisesRegex(PhaseVoteError, "Conflicting vote"):
            journal.sign_once(self.key, height=3, round_number=0,
                              phase="PREVOTE", block_hash=self.b,
                              parent_hash=self.parent)

    def test_conflicting_precommit_across_rounds_is_refused(self):
        journal = self.journal()
        with self.assertRaisesRegex(PhaseVoteError, "requires verified PREVOTE"):
            journal.sign_once(self.key, height=4, round_number=0,
                              phase="PRECOMMIT", block_hash=self.a,
                              parent_hash=self.parent)

    def test_prevotes_and_precommits_are_separate_slots(self):
        journal = self.journal()
        prevote = journal.sign_once(
            self.key, height=5, round_number=0, phase="PREVOTE",
            block_hash=self.a, parent_hash=self.parent)
        self.assertEqual(prevote["phase"], "PREVOTE")
        with self.assertRaisesRegex(PhaseVoteError, "requires verified PREVOTE"):
            journal.sign_once(
                self.key, height=5, round_number=0, phase="PRECOMMIT",
                block_hash=self.a, parent_hash=self.parent)

    def test_rejects_invalid_phase_and_boolean_height(self):
        with self.assertRaises(PhaseVoteError):
            self.journal().sign_once(
                self.key, height=True, round_number=0, phase="PREVOTE",
                block_hash=self.a, parent_hash=self.parent)
        with self.assertRaises(PhaseVoteError):
            self.journal().sign_once(
                self.key, height=1, round_number=0, phase="COMMIT",
                block_hash=self.a, parent_hash=self.parent)



    def test_precommit_is_blocked_without_prevote_quorum(self):
        from mg_chain_consensus import ValidatorSet
        from mg_chain_consensus_votes import PrecommitGate
        keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + __import__("hashlib").sha256(k.get_verifying_key().to_der()).hexdigest():
                k.get_verifying_key().to_der() for k in keys
        }
        validator_set = ValidatorSet(public)
        local = keys[0]
        journal = PhaseVoteJournal(str(Path(self.temp.name) / "gate.sqlite"))
        gate = PrecommitGate(validator_set, journal, height=8,
                             round_number=0, block_hash=self.a,
                             parent_hash=self.parent)
        for key in keys[:2]:
            vote = PhaseVoteJournal(str(Path(self.temp.name) / ("v" + str(keys.index(key)) + ".sqlite"))).sign_once(
                key, height=8, round_number=0, phase="PREVOTE",
                block_hash=self.a, parent_hash=self.parent)
            gate.add_prevote(vote)
        with self.assertRaisesRegex(PhaseVoteError, "quorum"):
            gate.make_precommit(local)

    def test_precommit_requires_three_matching_prevotes_and_local_prevote(self):
        import hashlib
        from mg_chain_consensus import ValidatorSet
        from mg_chain_consensus_votes import PrecommitGate
        keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + hashlib.sha256(k.get_verifying_key().to_der()).hexdigest():
                k.get_verifying_key().to_der() for k in keys
        }
        validator_set = ValidatorSet(public)
        from mg_chain_locking import LockStateStore
        gate = PrecommitGate(
            validator_set, PhaseVoteJournal(str(Path(self.temp.name) / "gate2.sqlite")),
            height=9, round_number=0, block_hash=self.a, parent_hash=self.parent,
            lock_store=LockStateStore(str(Path(self.temp.name) / "gate2-locks.sqlite"), validator_set))
        for i, key in enumerate(keys[:3]):
            journal = PhaseVoteJournal(str(Path(self.temp.name) / ("p" + str(i) + ".sqlite")))
            gate.add_prevote(journal.sign_once(
                key, height=9, round_number=0, phase="PREVOTE",
                block_hash=self.a, parent_hash=self.parent))
        result = gate.make_precommit(keys[0])
        self.assertEqual(result["phase"], "PRECOMMIT")
        self.assertTrue(verify_phase_vote(result, keys[0].get_verifying_key().to_der())["valid"])


    def test_precommit_refused_without_durable_lock_store(self):
        import hashlib
        from mg_chain_consensus import ValidatorSet
        from mg_chain_consensus_votes import PrecommitGate
        keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + hashlib.sha256(k.get_verifying_key().to_der()).hexdigest():
                k.get_verifying_key().to_der() for k in keys
        }
        validator_set = ValidatorSet(public)
        gate = PrecommitGate(
            validator_set,
            PhaseVoteJournal(str(Path(self.temp.name) / "no-lock-gate.sqlite")),
            height=11, round_number=0, block_hash=self.a, parent_hash=self.parent)
        status = None
        for i, key in enumerate(keys[:3]):
            journal = PhaseVoteJournal(str(Path(self.temp.name) / f"no-lock-pv-{i}.sqlite"))
            status = gate.add_prevote(journal.sign_once(
                key, height=11, round_number=0, phase="PREVOTE",
                block_hash=self.a, parent_hash=self.parent))
        self.assertTrue(status["prevote_quorum"])
        self.assertFalse(status["lock_store_ready"])
        self.assertFalse(status["precommit_allowed"])
        with self.assertRaisesRegex(PhaseVoteError, "durable validator lock store"):
            gate.make_precommit(keys[0])

    def test_precommit_gate_rejects_wrong_round_target(self):
        import hashlib
        from mg_chain_consensus import ValidatorSet
        from mg_chain_consensus_votes import PrecommitGate
        keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + hashlib.sha256(k.get_verifying_key().to_der()).hexdigest():
                k.get_verifying_key().to_der() for k in keys
        }
        gate = PrecommitGate(
            ValidatorSet(public),
            PhaseVoteJournal(str(Path(self.temp.name) / "gate3.sqlite")),
            height=10, round_number=1, block_hash=self.a, parent_hash=self.parent)
        wrong = PhaseVoteJournal(str(Path(self.temp.name) / "wrong.sqlite")).sign_once(
            keys[0], height=10, round_number=0, phase="PREVOTE",
            block_hash=self.a, parent_hash=self.parent)
        with self.assertRaisesRegex(PhaseVoteError, "active round"):
            gate.add_prevote(wrong)



    def _build_precommit_certificate(self, height=20):
        import hashlib
        from mg_chain_consensus import ValidatorSet
        from mg_chain_consensus_votes import PrecommitGate
        keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {"mgp1-" + hashlib.sha256(k.get_verifying_key().to_der()).hexdigest():
                  k.get_verifying_key().to_der() for k in keys}
        validator_set = ValidatorSet(public)
        prevotes = []
        for i, key in enumerate(keys[:3]):
            journal = PhaseVoteJournal(str(Path(self.temp.name) / f"cert-pv-{height}-{i}.sqlite"))
            prevotes.append(journal.sign_once(
                key, height=height, round_number=0, phase="PREVOTE",
                block_hash=self.a, parent_hash=self.parent))
        precommits = []
        for i, key in enumerate(keys[:3]):
            gate = PrecommitGate(
                validator_set,
                PhaseVoteJournal(str(Path(self.temp.name) / f"cert-pc-{height}-{i}.sqlite")),
                height=height, round_number=0, block_hash=self.a,
                parent_hash=self.parent,
                lock_store=__import__("mg_chain_locking").LockStateStore(
                    str(Path(self.temp.name) / f"cert-lock-{height}-{i}.sqlite"),
                    validator_set))
            for vote in prevotes:
                gate.add_prevote(vote)
            precommits.append(gate.make_precommit(key))
        return validator_set, precommits

    def test_precommit_certificate_requires_verified_quorum(self):
        from mg_chain_consensus_votes import verify_precommit_certificate
        validator_set, votes = self._build_precommit_certificate()
        result = verify_precommit_certificate(
            votes, validator_set, height=20, round_number=0,
            block_hash=self.a, parent_hash=self.parent)
        self.assertTrue(result["valid"])
        self.assertEqual(result["precommit_count"], 3)
        self.assertFalse(result["finalized"])

    def test_precommit_certificate_rejects_duplicate_validator(self):
        from mg_chain_consensus_votes import verify_precommit_certificate
        validator_set, votes = self._build_precommit_certificate(height=21)
        with self.assertRaisesRegex(PhaseVoteError, "Duplicate"):
            verify_precommit_certificate(
                [votes[0], votes[1], votes[0]], validator_set, height=21,
                round_number=0, block_hash=self.a, parent_hash=self.parent)

    def test_precommit_certificate_rejects_wrong_target(self):
        from mg_chain_consensus_votes import verify_precommit_certificate
        validator_set, votes = self._build_precommit_certificate(height=22)
        with self.assertRaisesRegex(PhaseVoteError, "target mismatch"):
            verify_precommit_certificate(
                votes, validator_set, height=22, round_number=0,
                block_hash=self.b, parent_hash=self.parent)

    def test_precommit_certificate_rejects_insufficient_quorum(self):
        from mg_chain_consensus_votes import verify_precommit_certificate
        validator_set, votes = self._build_precommit_certificate(height=23)
        with self.assertRaisesRegex(PhaseVoteError, "quorum"):
            verify_precommit_certificate(
                votes[:2], validator_set, height=23, round_number=0,
                block_hash=self.a, parent_hash=self.parent)


    def test_same_prevote_with_different_valid_ecdsa_signature_is_idempotent(self):
        import base64
        import hashlib
        import json
        from mg_chain_consensus import ValidatorSet
        from mg_chain_consensus_votes import DOMAIN, PrecommitGate, util

        keys = [self.key] + [SigningKey.generate(curve=NIST256p) for _ in range(3)]
        public = {}
        for key in keys:
            der = key.get_verifying_key().to_der()
            public["mgp1-" + hashlib.sha256(der).hexdigest()] = der
        validator_set = ValidatorSet(public)
        gate = PrecommitGate(
            validator_set, self.journal(), height=24, round_number=0,
            block_hash=self.a, parent_hash=self.parent,
        )
        first = self.journal().sign_once(
            self.key, height=24, round_number=0, phase="PREVOTE",
            block_hash=self.a, parent_hash=self.parent,
        )
        unsigned = {key: value for key, value in first.items() if key != "signature"}
        payload = DOMAIN + json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        alternate = dict(first)
        alternate["signature"] = base64.b64encode(self.key.sign(
            payload, hashfunc=hashlib.sha256, sigencode=util.sigencode_der
        )).decode("ascii")
        self.assertNotEqual(first["signature"], alternate["signature"])
        self.assertTrue(gate.add_prevote(first)["accepted"])
        result = gate.add_prevote(alternate)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["prevote_count"], 1)


if __name__ == "__main__":
    unittest.main()
