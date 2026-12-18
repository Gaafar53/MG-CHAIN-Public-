import hashlib
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus import ValidatorSet
from mg_chain_consensus_votes import PhaseVoteJournal
from mg_chain_lock_proofs import LockProofError, verify_lock_proof


class LockProofTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        public = {
            "mgp1-" + hashlib.sha256(k.get_verifying_key().to_der()).hexdigest():
            k.get_verifying_key().to_der() for k in self.keys
        }
        self.validators = ValidatorSet(public)
        self.block, self.parent = "a" * 64, "b" * 64

    def proof(self, *, height=8, round_number=2, block=None, parent=None,
              keys=None):
        block, parent = block or self.block, parent or self.parent
        votes = []
        for i, key in enumerate(keys or self.keys[:3]):
            journal = PhaseVoteJournal(
                str(Path(self.tmp.name) / f"v-{height}-{round_number}-{i}.sqlite"))
            votes.append(journal.sign_once(
                key, height=height, round_number=round_number,
                phase="PREVOTE", block_hash=block, parent_hash=parent))
        return {"height": height, "round": round_number,
                "block_hash": block, "parent_hash": parent,
                "prevotes": votes}

    def test_valid_quorum_proof(self):
        result = verify_lock_proof(self.proof(), self.validators,
                                   height=8, round_number=2)
        self.assertTrue(result["valid"])
        self.assertEqual(result["signer_count"], 3)
        self.assertEqual(result["status"], "VERIFIED_LOCK_PROOF_ONLY")

    def test_missing_or_insufficient_proof_rejected(self):
        proof = self.proof()
        proof["prevotes"] = proof["prevotes"][:2]
        with self.assertRaisesRegex(LockProofError, "quorum"):
            verify_lock_proof(proof, self.validators)
        with self.assertRaises(LockProofError):
            verify_lock_proof(None, self.validators)

    def test_duplicate_signer_rejected(self):
        proof = self.proof()
        proof["prevotes"] = [proof["prevotes"][0],
                             proof["prevotes"][1],
                             proof["prevotes"][0]]
        with self.assertRaisesRegex(LockProofError, "Duplicate"):
            verify_lock_proof(proof, self.validators)

    def test_wrong_expected_target_rejected(self):
        with self.assertRaisesRegex(LockProofError, "parent_hash mismatch"):
            verify_lock_proof(self.proof(), self.validators,
                              parent_hash="c" * 64)

    def test_vote_target_mismatch_rejected(self):
        proof = self.proof()
        proof["prevotes"][0] = dict(proof["prevotes"][0],
                                    block_hash="c" * 64)
        with self.assertRaises(LockProofError):
            verify_lock_proof(proof, self.validators)

    def test_non_prevote_rejected(self):
        proof = self.proof()
        proof["prevotes"][0] = dict(proof["prevotes"][0],
                                    phase="PRECOMMIT")
        with self.assertRaises(LockProofError):
            verify_lock_proof(proof, self.validators)

    def test_wrong_chain_or_bad_signature_rejected(self):
        proof = self.proof()
        proof["prevotes"][0] = dict(proof["prevotes"][0], chain_id=7777)
        with self.assertRaises(LockProofError):
            verify_lock_proof(proof, self.validators)


if __name__ == "__main__":
    unittest.main()
