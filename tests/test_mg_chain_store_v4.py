import copy
import json
import os
import sqlite3
import tempfile
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_block_v4 import build_block_v4
from mg_chain_consensus_votes_v4 import create_vote_v4, validator_id_v4
from mg_chain_genesis_v4 import build_genesis_manifest_v4, genesis_hash_v4
from mg_chain_pipeline_v4 import stage_genesis_child_block_v4
from mg_chain_store_v4 import V4CandidateStore, V4CandidateStoreError
from mg_chain_signed_transaction_v4 import build_signed_transfer_v4, derive_address_v4


class V4CandidateStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "v4-candidates.sqlite")
        alice = SigningKey.from_secret_exponent(301, curve=NIST256p)
        self.alice_key = alice
        bob = SigningKey.from_secret_exponent(302, curve=NIST256p)
        self.alice = derive_address_v4(alice.get_verifying_key().to_der())
        self.bob = derive_address_v4(bob.get_verifying_key().to_der())
        self.manifest = build_genesis_manifest_v4(
            total_supply="1000",
            allocations={self.alice: "700", self.bob: "300"},
        )
        self.genesis_hash = genesis_hash_v4(self.manifest)
        validators = [SigningKey.from_secret_exponent(i, curve=NIST256p)
                      for i in range(401, 405)]
        self.validator_keys = validators
        self.validators = {
            validator_id_v4(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in validators
        }
        self.epoch = 6
        proposer = next(iter(self.validators))
        tx = build_signed_transfer_v4(
            alice, recipient=self.bob, amount="20", nonce="1",
        )
        self.block = build_block_v4(
            height=1, parent_hash=self.genesis_hash,
            proposer_id=proposer, transactions=[tx],
        )
        self.round = 0
        self.prevotes = self.votes("PREVOTE")
        self.precommits = self.votes("PRECOMMIT")
        self.store = V4CandidateStore(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def votes(self, phase, count=3, block=None):
        block = self.block if block is None else block
        return [
            create_vote_v4(
                key, self.validators, validator_set_epoch=self.epoch,
                height=block["height"], round_number=self.round, phase=phase,
                block_hash=block["block_hash"],
                parent_hash=block["parent_hash"],
            )
            for key in self.validator_keys[:count]
        ]

    def save(self, store=None, **overrides):
        args = {
            "manifest": self.manifest,
            "block": self.block,
            "prevotes": self.prevotes,
            "precommits": self.precommits,
            "validator_public_keys": self.validators,
            "validator_set_epoch": self.epoch,
            "round_number": self.round,
        }
        args.update(overrides)
        return (store or self.store).save_candidate(**args)

    def recover(self, store=None, **overrides):
        args = {
            "trusted_genesis_manifest": self.manifest,
            "expected_genesis_hash": self.genesis_hash,
            "validator_public_keys": self.validators,
            "expected_validator_set_epoch": self.epoch,
            "expected_round_number": self.round,
        }
        args.update(overrides)
        return (store or self.store).verify_recovered_candidate(
            self.block["block_hash"], **args,
        )

    def make_height_two_extension(self):
        parent_state = stage_genesis_child_block_v4(
            self.manifest, self.block)["candidate_state"]
        tx = build_signed_transfer_v4(
            self.alice_key, recipient=self.bob, amount="7", nonce="2",
        )
        proposer = next(iter(self.validators))
        block = build_block_v4(
            height=2, parent_hash=self.block["block_hash"],
            proposer_id=proposer, transactions=[tx],
        )
        return parent_state, block, self.votes("PREVOTE", block=block), self.votes(
            "PRECOMMIT", block=block)

    def test_height_two_extension_reopens_and_reexecutes_from_external_parent_anchor(self):
        self.save()
        parent_state, block, prevotes, precommits = self.make_height_two_extension()
        saved = self.store.save_candidate_extension(
            self.manifest, block, parent_state, prevotes, precommits,
            self.validators, expected_height=2,
            expected_parent_hash=self.block["block_hash"],
            validator_set_epoch=self.epoch, round_number=self.round,
        )
        reopened = V4CandidateStore(self.path)
        recovered = reopened.verify_recovered_extension(
            block["block_hash"], trusted_genesis_manifest=self.manifest,
            expected_genesis_hash=self.genesis_hash,
            trusted_parent_state=parent_state,
            expected_parent_hash=self.block["block_hash"], expected_height=2,
            validator_public_keys=self.validators,
            expected_validator_set_epoch=self.epoch,
            expected_round_number=self.round,
        )
        self.assertTrue(saved["stored"])
        self.assertTrue(recovered["valid"])
        self.assertTrue(recovered["state_reexecution_verified"])
        self.assertEqual(recovered["state_root"], saved["state_root"])
        self.assertFalse(recovered["committed"])
        self.assertFalse(recovered["finalized"])

    def test_height_two_extension_rejects_parent_mismatch_and_untrusted_parent_state(self):
        parent_state, block, prevotes, precommits = self.make_height_two_extension()
        with self.assertRaisesRegex(V4CandidateStoreError, "failed validation"):
            self.store.save_candidate_extension(
                self.manifest, block, parent_state, prevotes, precommits,
                self.validators, expected_height=2,
                expected_parent_hash="f" * 64,
                validator_set_epoch=self.epoch, round_number=self.round,
            )
        self.store.save_candidate_extension(
            self.manifest, block, parent_state, prevotes, precommits,
            self.validators, expected_height=2,
            expected_parent_hash=self.block["block_hash"],
            validator_set_epoch=self.epoch, round_number=self.round,
        )
        wrong_parent_state = copy.deepcopy(parent_state)
        wrong_parent_state["accounts"][self.alice]["balance"] = "679"
        wrong_parent_state["accounts"][self.bob]["balance"] = "321"
        with self.assertRaisesRegex(V4CandidateStoreError, "trusted parent state"):
            self.store.verify_recovered_extension(
                block["block_hash"], trusted_genesis_manifest=self.manifest,
                expected_genesis_hash=self.genesis_hash,
                trusted_parent_state=wrong_parent_state,
                expected_parent_hash=self.block["block_hash"], expected_height=2,
                validator_public_keys=self.validators,
                expected_validator_set_epoch=self.epoch,
                expected_round_number=self.round,
            )

    def test_store_reopen_and_full_reexecution_recovery(self):
        saved = self.save()
        self.assertTrue(saved["stored"])
        self.assertFalse(saved["committed"])
        self.assertFalse(saved["finalized"])
        reopened = V4CandidateStore(self.path)
        recovered = self.recover(reopened)
        self.assertTrue(recovered["valid"])
        self.assertTrue(recovered["prevote_quorum_verified"])
        self.assertTrue(recovered["precommit_quorum_verified"])
        self.assertTrue(recovered["state_reexecution_verified"])
        self.assertEqual(recovered["state_root"], saved["state_root"])
        self.assertFalse(recovered["committed"])
        self.assertFalse(recovered["finalized"])

    def test_duplicate_candidate_and_invalid_quorum_are_rejected(self):
        self.save()
        with self.assertRaisesRegex(V4CandidateStoreError, "already exists"):
            self.save()
        with self.assertRaisesRegex(V4CandidateStoreError, "failed validation"):
            self.save(precommits=self.precommits[:2])

    def test_recovery_requires_trusted_genesis_validator_and_round_anchors(self):
        self.save()
        with self.assertRaisesRegex(V4CandidateStoreError, "Genesis anchor"):
            self.recover(expected_genesis_hash="f" * 64)
        with self.assertRaisesRegex(V4CandidateStoreError, "validator-set or round"):
            self.recover(expected_validator_set_epoch=self.epoch + 1)
        with self.assertRaisesRegex(V4CandidateStoreError, "validator-set or round"):
            self.recover(expected_round_number=self.round + 1)

    def test_tampered_state_fails_deterministic_recovery(self):
        self.save()
        with sqlite3.connect(self.path) as db:
            db.execute(
                "UPDATE v4_candidates SET state_json=? WHERE block_hash=?",
                (json.dumps({"broken": True}).encode(), self.block["block_hash"]),
            )
        with self.assertRaises(V4CandidateStoreError):
            self.recover()

    def test_tampered_certificate_fails_recovery(self):
        self.save()
        forged = [dict(vote) for vote in self.prevotes]
        forged[0]["block_hash"] = "f" * 64
        with sqlite3.connect(self.path) as db:
            db.execute(
                "UPDATE v4_candidates SET prevotes_json=? WHERE block_hash=?",
                (json.dumps(forged, sort_keys=True, separators=(",", ":")).encode(),
                 self.block["block_hash"]),
            )
        with self.assertRaisesRegex(V4CandidateStoreError, "revalidation"):
            self.recover()

    def test_integrity_listing_and_non_memory_path(self):
        with self.assertRaisesRegex(V4CandidateStoreError, "durable"):
            V4CandidateStore(":memory:")
        self.save()
        self.assertTrue(self.store.integrity_check()["ok"])
        self.assertEqual(len(self.store.list_candidates()), 1)
        with self.assertRaises(V4CandidateStoreError):
            self.store.list_candidates(limit=0)


if __name__ == "__main__":
    unittest.main()
