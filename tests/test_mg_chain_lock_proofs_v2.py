import base64
import hashlib
import unittest

from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_crypto import NIST256p, SigningKey, util
import mg_chain_consensus_votes_v2 as votes_v2
from mg_chain_lock_proofs_v2 import V2LockProofError, verify_v2_lock_proof


class V2LockProofTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.validators = {
            validator_id_v2(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.height = 12
        self.round = 2
        self.block_hash = "b" * 64
        self.parent_hash = "a" * 64

    def _votes(self, phase="PREVOTE"):
        result = []
        for key in self.keys[:3]:
            identity = validator_id_v2(key.get_verifying_key().to_der())
            vote = {
                "network": "MG-CHAIN", "chain_id": 7737005,
                "protocol_version": 2, "height": self.height,
                "round": self.round, "phase": phase,
                "block_hash": self.block_hash, "parent_hash": self.parent_hash,
                "validator_id": identity,
            }
            vote["signature"] = base64.b64encode(key.sign(
                votes_v2._payload(vote), hashfunc=hashlib.sha256,
                sigencode=util.sigencode_der,
            )).decode("ascii")
            result.append(vote)
        return result

    def _proof(self, votes=None):
        return {
            "height": self.height, "round": self.round,
            "block_hash": self.block_hash, "parent_hash": self.parent_hash,
            "prevotes": self._votes() if votes is None else votes,
        }

    def test_valid_v2_lock_proof_is_evidence_only(self):
        result = verify_v2_lock_proof(
            self._proof(), self.validators, height=self.height,
            round_number=self.round, block_hash=self.block_hash,
            parent_hash=self.parent_hash,
        )
        self.assertTrue(result["valid"])
        self.assertEqual(result["signer_count"], 3)
        self.assertFalse(result["unlock_authorized"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_duplicate_signer_is_rejected(self):
        votes = self._votes()
        votes[1] = dict(votes[0])
        with self.assertRaisesRegex(V2LockProofError, "Duplicate"):
            verify_v2_lock_proof(self._proof(votes), self.validators)

    def test_wrong_target_is_rejected(self):
        with self.assertRaisesRegex(V2LockProofError, "parent_hash mismatch"):
            verify_v2_lock_proof(
                self._proof(), self.validators, parent_hash="c" * 64
            )

    def test_wrong_chain_or_protocol_is_rejected(self):
        for field, value in (("chain_id", 7777), ("protocol_version", 1)):
            with self.subTest(field=field):
                votes = self._votes()
                votes[0][field] = value
                with self.assertRaises(V2LockProofError):
                    verify_v2_lock_proof(self._proof(votes), self.validators)

    def test_wrong_network_is_rejected(self):
        votes = self._votes()
        votes[0]["network"] = "OTHER"
        with self.assertRaisesRegex(V2LockProofError, "network"):
            verify_v2_lock_proof(self._proof(votes), self.validators)

    def test_precommit_is_not_a_lock_proof(self):
        with self.assertRaisesRegex(V2LockProofError, "PREVOTE"):
            verify_v2_lock_proof(
                self._proof(self._votes(phase="PRECOMMIT")), self.validators
            )

    def test_legacy_vote_schema_is_rejected(self):
        legacy = [{
            "phase": "PREVOTE", "height": self.height, "round": self.round,
            "block_hash": self.block_hash, "parent_hash": self.parent_hash,
            "validator_id": identity, "signature": "not-a-v2-signature",
        } for identity in list(self.validators)[:3]]
        with self.assertRaises(V2LockProofError):
            verify_v2_lock_proof(self._proof(legacy), self.validators)

    def test_insufficient_quorum_is_rejected(self):
        with self.assertRaisesRegex(V2LockProofError, "quorum"):
            verify_v2_lock_proof(self._proof(self._votes()[:2]), self.validators)


if __name__ == "__main__":
    unittest.main()
