import contextlib
import base64
import json
import sqlite3
import hashlib
import tempfile
import unittest
from pathlib import Path

from mg_chain_commit_store_v2 import V2CommitStore, V2CommitStoreError
from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_crypto import NIST256p, SigningKey, util
import mg_chain_consensus_votes_v2 as votes_v2
from mg_chain_state_v2 import build_block_v2, transaction_id_v2
from mg_chain_round_change_v2 import sign_v2_round_change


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

    def votes(self, phase, block=None, height=1, parent=None, round_number=0,
              signer_keys=None):
        block = self.block if block is None else block
        parent = self.parent if parent is None else parent
        result = []
        for key in (self.keys[:3] if signer_keys is None else signer_keys):
            identity = validator_id_v2(key.get_verifying_key().to_der())
            vote = {
                "network": "MG-CHAIN", "chain_id": 7737005,
                "protocol_version": 2, "height": height, "round": round_number,
                "phase": phase, "block_hash": block["block_hash"],
                "parent_hash": parent, "validator_id": identity,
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

    def round_change_bundle(self):
        lock = {
            "round": 0, "block_hash": self.block["block_hash"],
            "parent_hash": self.parent,
        }
        messages = [
            sign_v2_round_change(
                key, height=1, new_round=1, lock=lock,
            )
            for key in self.keys[:3]
        ]
        proof = {
            "height": 1, "round": 0,
            "block_hash": self.block["block_hash"],
            "parent_hash": self.parent,
            "prevotes": self.votes("PREVOTE", round_number=0),
        }
        return {
            "messages": messages,
            "lock_proofs_by_validator": {
                message["validator_id"]: proof for message in messages
            },
        }

    def commit_second(self, parent_state):
        parent_hash = self.block["block_hash"]
        block = build_block_v2(
            height=2, parent_hash=parent_hash, proposer_id=self.proposer,
            transactions=[],
        )
        return self.store.commit_block_v2(
            block,
            self.votes("PREVOTE", block, 2, parent_hash),
            self.votes("PRECOMMIT", block, 2, parent_hash),
            self.validators, parent_state, expected_height=2,
            expected_parent_hash=parent_hash, round_number=0,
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

    def test_idempotent_retry_accepts_same_evidence_with_fresh_ecdsa_signatures(self):
        self.commit()
        retry = self.store.commit_block_v2(
            self.block,
            self.votes("PREVOTE"),
            self.votes("PRECOMMIT"),
            self.validators, self.state, expected_height=1,
            expected_parent_hash=self.parent, round_number=0,
        )
        self.assertEqual(retry["block_hash"], self.block["block_hash"])
        self.assertEqual(self.store.get_tip()["height"], 1)

    def test_idempotent_retry_rejects_different_valid_certificate_evidence(self):
        self.commit()
        with self.assertRaisesRegex(
            V2CommitStoreError, "does not match the revalidated commit candidate"
        ):
            self.store.commit_block_v2(
                self.block,
                self.votes("PREVOTE", signer_keys=self.keys[1:]),
                self.votes("PRECOMMIT", signer_keys=self.keys[1:]),
                self.validators, self.state, expected_height=1,
                expected_parent_hash=self.parent, round_number=0,
            )
        self.assertEqual(self.store.get_tip()["height"], 1)
        stored = self.store.get_block(1)
        self.assertEqual(
            [vote["validator_id"] for vote in stored["prevotes"]],
            [vote["validator_id"] for vote in self.votes("PREVOTE")],
        )

    def test_repeating_identical_transfer_commit_is_idempotent(self):
        payload = {
            "sender": "mg1-alice", "recipient": "mg1-bob",
            "amount": "250000000000000000", "nonce": "1",
        }
        tx = {
            "tx_id": transaction_id_v2("transfer", payload),
            "type": "transfer", "payload": payload,
        }
        block = build_block_v2(
            height=1, parent_hash=self.parent, proposer_id=self.proposer,
            transactions=[tx],
        )
        prevotes = self.votes("PREVOTE", block=block)
        precommits = self.votes("PRECOMMIT", block=block)
        first = self.store.commit_block_v2(
            block, prevotes, precommits, self.validators, self.state,
            expected_height=1, expected_parent_hash=self.parent, round_number=0,
        )
        retry = self.store.commit_block_v2(
            block, prevotes, precommits, self.validators, self.state,
            expected_height=1, expected_parent_hash=self.parent, round_number=0,
        )
        self.assertEqual(first["block_hash"], retry["block_hash"])
        self.assertEqual(self.store.get_tip()["height"], 1)
        recovered = self.store.get_block(1)
        self.assertEqual(
            recovered["state"]["accounts"]["mg1-alice"]["balance"],
            "750000000000000000",
        )
        self.assertEqual(
            recovered["state"]["accounts"]["mg1-bob"]["balance"],
            "250000000000000000",
        )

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

    def test_height_two_rejects_parent_state_not_matching_canonical_tip(self):
        self.commit()
        altered = {
            "protocol_version": 2,
            "accounts": {
                "mg1-alice": {"balance": "900000000000000000", "nonce": "0"},
                "mg1-bob": {"balance": "100000000000000000", "nonce": "0"},
            },
            "total_supply": "1000000000000000000",
        }
        with self.assertRaisesRegex(
            V2CommitStoreError, "does not match canonical tip state"
        ):
            self.commit_second(altered)
        self.assertEqual(self.store.get_tip()["height"], 1)

    def test_height_two_accepts_exact_canonical_parent_state(self):
        self.commit()
        result = self.commit_second(self.state)
        self.assertTrue(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertEqual(self.store.get_tip()["height"], 2)
        recovered = self.store.get_block(2)
        self.assertEqual(recovered["state"], self.state)

    def test_higher_round_commit_rejects_unverified_caller_claim(self):
        evidence = {"valid": True, "height": 1, "new_round": 1}
        with self.assertRaisesRegex(V2CommitStoreError, "complete signed round-change evidence"):
            self.store.commit_block_v2(
                self.block, self.votes("PREVOTE", round_number=1),
                self.votes("PRECOMMIT", round_number=1),
                self.validators, self.state, expected_height=1,
                expected_parent_hash=self.parent, round_number=1,
                round_change_evidence=evidence,
            )
        self.assertEqual(self.store.get_tip()["height"], 0)

    def test_higher_round_commit_persists_verified_signed_evidence(self):
        evidence = self.round_change_bundle()
        result = self.store.commit_block_v2(
            self.block, self.votes("PREVOTE", round_number=1),
            self.votes("PRECOMMIT", round_number=1),
            self.validators, self.state, expected_height=1,
            expected_parent_hash=self.parent, round_number=1,
            round_change_evidence=evidence,
        )
        self.assertTrue(result["round_change_verified"])
        recovered = self.store.get_block(1)
        self.assertEqual(recovered["round_change_evidence"], evidence)
        self.assertEqual(self.store.get_tip()["height"], 1)


    def test_recovery_rejects_tampered_block_hash(self):
        self.commit()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            block = json.loads(db.execute(
                "SELECT block_json FROM v2_blocks WHERE height=1"
            ).fetchone()[0])
            block["proposer_id"] = "mgp1-" + "0" * 64
            db.execute(
                "UPDATE v2_blocks SET block_json=? WHERE height=1",
                (json.dumps(block, sort_keys=True, separators=(",", ":")),),
            )
        with self.assertRaisesRegex(V2CommitStoreError, "recovery validation"):
            self.store.get_tip()

    def test_recovery_rejects_missing_tip_row(self):
        self.commit()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM v2_tip WHERE singleton=1")
        with self.assertRaisesRegex(V2CommitStoreError, "without a canonical tip"):
            self.store.verify_recovery()

    def test_recovery_rejects_state_root_mismatch(self):
        self.commit()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE v2_blocks SET state_root=? WHERE height=1",
                ("f" * 64,),
            )
        with self.assertRaisesRegex(V2CommitStoreError, "state root mismatch"):
            self.store.get_tip()

    def test_recovery_rejects_parent_link_discontinuity(self):
        self.commit()
        self.commit_second(self.state)
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE v2_blocks SET parent_hash=? WHERE height=2",
                ("c" * 64,),
            )
        with self.assertRaises(V2CommitStoreError):
            self.store.verify_recovery()


if __name__ == "__main__":
    unittest.main()
