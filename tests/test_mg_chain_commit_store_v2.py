import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

from mg_chain_commit_store_v2 import V2CommitStore, V2CommitStoreError
from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_crypto import NIST256p, SigningKey, util
import mg_chain_consensus_votes_v2 as votes_v2
from mg_chain_state_v2 import build_block_v2


class V2CommitStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "chain.sqlite3")
        self.store = V2CommitStore(self.path)
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.validators = {
            validator_id_v2(k.get_verifying_key().to_der()): k.get_verifying_key().to_der()
            for k in self.keys
        }
        self.proposer = next(iter(self.validators))
        self.parent = "a" * 64
        self.state = {
            "protocol_version": 2,
            "accounts": {"mg1-alice": {"balance": "1000000000000000000", "nonce": "0"}},
            "total_supply": "1000000000000000000",
        }
        self.block = build_block_v2(
            height=1, parent_hash=self.parent, proposer_id=self.proposer,
            transactions=[],
        )

    def tearDown(self):
        self.temp.cleanup()

    def votes(self, phase):
        result = []
        for key in self.keys[:3]:
            identity = validator_id_v2(key.get_verifying_key().to_der())
            vote = {
                "network": "MG-CHAIN", "chain_id": 7737005,
                "protocol_version": 2, "height": 1, "round": 0,
                "phase": phase, "block_hash": self.block["block_hash"],
                "parent_hash": self.parent, "validator_id": identity,
            }
            vote["signature"] = base64.b64encode(key.sign(
                votes_v2._payload(vote), hashfunc=hashlib.sha256,
                sigencode=util.sigencode_der,
            )).decode("ascii")
            result.append(vote)
        return result

    def commit(self):
        return self.store.commit_block_v2(
            self.block, self.votes("PREVOTE"), self.votes("PRECOMMIT"),
            self.validators, self.state, expected_height=1,
            expected_parent_hash=self.parent, round_number=0,
        )

    def test_commit_advances_tip_and_recovers(self):
        result = self.commit()
        self.assertTrue(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertEqual(self.store.get_tip()["block_hash"], self.block["block_hash"])
        reopened = V2CommitStore(self.path)
        recovered = reopened.get_block(1)
        self.assertEqual(recovered["state"], self.state)
        self.assertTrue(recovered["committed"])
        self.assertFalse(recovered["finalized"])
        self.assertTrue(reopened.integrity_check()["ok"])

    def test_repeating_identical_commit_is_idempotent(self):
        first = self.commit()
        second = self.commit()
        self.assertEqual(second["block_hash"], first["block_hash"])
        self.assertEqual(self.store.get_tip()["height"], 1)

    def test_wrong_precommit_quorum_is_rejected(self):
        with self.assertRaisesRegex(V2CommitStoreError, "Insufficient"):
            self.store.commit_block_v2(
                self.block, self.votes("PREVOTE"), self.votes("PRECOMMIT")[:2],
                self.validators, self.state, expected_height=1,
                expected_parent_hash=self.parent, round_number=0,
            )

    def test_different_block_at_committed_height_is_rejected(self):
        self.commit()
        other = build_block_v2(
            height=1, parent_hash=self.parent, proposer_id=self.proposer,
            transactions=[],
        )
        other["block_hash"] = "f" * 64
        with self.assertRaises(V2CommitStoreError):
            self.store.commit_block_v2(
                other, self.votes("PREVOTE"), self.votes("PRECOMMIT"),
                self.validators, self.state, expected_height=1,
                expected_parent_hash=self.parent, round_number=0,
            )

    def test_higher_round_commit_is_blocked_until_lock_evidence_exists(self):
        with self.assertRaisesRegex(V2CommitStoreError, "Higher-round"):
            self.store.commit_block_v2(
                self.block, self.votes("PREVOTE"), self.votes("PRECOMMIT"),
                self.validators, self.state, expected_height=1,
                expected_parent_hash=self.parent, round_number=1,
            )


if __name__ == "__main__":
    unittest.main()
