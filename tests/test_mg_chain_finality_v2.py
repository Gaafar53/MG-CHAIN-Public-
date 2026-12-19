import base64
import hashlib
import unittest

from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_crypto import NIST256p, SigningKey, util
import mg_chain_consensus_votes_v2 as votes_v2
from mg_chain_finality_v2 import (
    V2FinalityEvidenceError, verify_precommit_certificate_v2,
)


class V2FinalityEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.validators = {
            validator_id_v2(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.height = 3
        self.round = 1
        self.block_hash = "b" * 64
        self.parent_hash = "a" * 64

    def votes(self):
        result = []
        for key in self.keys[:3]:
            identity = validator_id_v2(key.get_verifying_key().to_der())
            vote = {
                "network": "MG-CHAIN", "chain_id": 7737005,
                "protocol_version": 2, "height": self.height,
                "round": self.round, "phase": "PRECOMMIT",
                "block_hash": self.block_hash, "parent_hash": self.parent_hash,
                "validator_id": identity,
            }
            vote["signature"] = base64.b64encode(key.sign(
                votes_v2._payload(vote), hashfunc=hashlib.sha256,
                sigencode=util.sigencode_der,
            )).decode("ascii")
            result.append(vote)
        return result

    def test_valid_precommit_quorum_is_evidence_only(self):
        result = verify_precommit_certificate_v2(
            self.votes(), self.validators, height=self.height,
            round_number=self.round, block_hash=self.block_hash,
            parent_hash=self.parent_hash,
        )
        self.assertTrue(result["valid"])
        self.assertEqual(result["valid_votes"], 3)
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_wrong_phase_is_rejected(self):
        votes = self.votes()
        votes[0]["phase"] = "PREVOTE"
        with self.assertRaisesRegex(V2FinalityEvidenceError, "phase"):
            verify_precommit_certificate_v2(
                votes, self.validators, height=self.height,
                round_number=self.round, block_hash=self.block_hash,
                parent_hash=self.parent_hash,
            )

    def test_insufficient_quorum_is_rejected(self):
        with self.assertRaisesRegex(V2FinalityEvidenceError, "Insufficient"):
            verify_precommit_certificate_v2(
                self.votes()[:2], self.validators, height=self.height,
                round_number=self.round, block_hash=self.block_hash,
                parent_hash=self.parent_hash,
            )

    def test_target_mismatch_is_rejected(self):
        votes = self.votes()
        votes[0]["parent_hash"] = "c" * 64
        with self.assertRaisesRegex(V2FinalityEvidenceError, "target"):
            verify_precommit_certificate_v2(
                votes, self.validators, height=self.height,
                round_number=self.round, block_hash=self.block_hash,
                parent_hash=self.parent_hash,
            )


    def test_duplicate_validator_is_rejected(self):
        votes = self.votes()
        votes[1] = dict(votes[0])
        with self.assertRaisesRegex(V2FinalityEvidenceError, "duplicate"):
            verify_precommit_certificate_v2(
                votes, self.validators, height=self.height,
                round_number=self.round, block_hash=self.block_hash,
                parent_hash=self.parent_hash,
            )

    def test_wrong_chain_id_is_rejected(self):
        votes = self.votes()
        votes[0]["chain_id"] = 7777
        with self.assertRaisesRegex(V2FinalityEvidenceError, "chain"):
            verify_precommit_certificate_v2(
                votes, self.validators, height=self.height,
                round_number=self.round, block_hash=self.block_hash,
                parent_hash=self.parent_hash,
            )

    def test_wrong_protocol_version_is_rejected(self):
        votes = self.votes()
        votes[0]["protocol_version"] = 1
        with self.assertRaisesRegex(V2FinalityEvidenceError, "version"):
            verify_precommit_certificate_v2(
                votes, self.validators, height=self.height,
                round_number=self.round, block_hash=self.block_hash,
                parent_hash=self.parent_hash,
            )


if __name__ == "__main__":
    unittest.main()
