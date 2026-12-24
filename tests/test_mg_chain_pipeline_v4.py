import copy
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_block_v4 import build_block_v4
from mg_chain_genesis_v4 import build_genesis_manifest_v4, genesis_hash_v4
from mg_chain_pipeline_v4 import (
    V4PipelineError,
    stage_certified_genesis_child_block_v4,
    stage_certified_block_v4,
    stage_genesis_child_block_v4,
)
from mg_chain_consensus_votes_v4 import create_vote_v4, validator_id_v4
from mg_chain_signed_transaction_v4 import build_signed_transfer_v4, derive_address_v4


class V4GenesisPipelineTests(unittest.TestCase):
    def setUp(self):
        self.alice_key = SigningKey.from_secret_exponent(71, curve=NIST256p)
        self.bob_key = SigningKey.from_secret_exponent(73, curve=NIST256p)
        self.alice = derive_address_v4(self.alice_key.get_verifying_key().to_der())
        self.bob = derive_address_v4(self.bob_key.get_verifying_key().to_der())
        self.manifest = build_genesis_manifest_v4(
            total_supply="1000",
            allocations={self.alice: "700", self.bob: "300"},
        )
        self.validator_keys = [
            SigningKey.from_secret_exponent(i, curve=NIST256p)
            for i in range(101, 105)
        ]
        self.validators = {
            validator_id_v4(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.validator_keys
        }
        self.proposer = next(iter(self.validators))

    def block(self, *, parent_hash=None, height=1, transactions=None):
        return build_block_v4(
            height=height,
            parent_hash=parent_hash or genesis_hash_v4(self.manifest),
            proposer_id=self.proposer,
            transactions=[] if transactions is None else transactions,
        )

    def votes(self, block, phase, count=3):
        return [
            create_vote_v4(
                key, self.validators, validator_set_epoch=4,
                height=block["height"], round_number=0, phase=phase,
                block_hash=block["block_hash"],
                parent_hash=block["parent_hash"],
            )
            for key in self.validator_keys[:count]
        ]

    def test_genesis_linked_transfer_stages_without_commit_or_finality(self):
        transaction = build_signed_transfer_v4(
            self.alice_key, recipient=self.bob, amount="25", nonce="1",
        )
        block = self.block(transactions=[transaction])
        result = stage_genesis_child_block_v4(self.manifest, block)
        self.assertTrue(result["valid"])
        self.assertTrue(result["staged"])
        self.assertEqual(result["height"], 1)
        self.assertEqual(result["parent_hash"], result["genesis_hash"])
        self.assertEqual(result["candidate_state"]["accounts"][self.alice]["balance"], "675")
        self.assertEqual(result["candidate_state"]["accounts"][self.bob]["balance"], "325")
        self.assertTrue(result["supply_conserved"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["persisted"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_non_genesis_parent_is_rejected(self):
        block = self.block(parent_hash="f" * 64)
        with self.assertRaises(V4PipelineError):
            stage_genesis_child_block_v4(self.manifest, block)

    def test_height_other_than_one_is_rejected(self):
        block = self.block(height=2)
        with self.assertRaisesRegex(V4PipelineError, "height"):
            stage_genesis_child_block_v4(self.manifest, block)

    def test_invalid_manifest_cannot_stage_and_input_remains_unchanged(self):
        altered_manifest = copy.deepcopy(self.manifest)
        altered_manifest["total_supply"] = "999"
        original_block = self.block()
        snapshot = copy.deepcopy(original_block)
        with self.assertRaises(V4PipelineError):
            stage_genesis_child_block_v4(altered_manifest, original_block)
        self.assertEqual(original_block, snapshot)

    def test_stage_with_both_phase_certificates_is_still_not_finalized(self):
        block = self.block()
        result = stage_certified_genesis_child_block_v4(
            self.manifest, block,
            self.votes(block, "PREVOTE"), self.votes(block, "PRECOMMIT"),
            self.validators, validator_set_epoch=4, round_number=0,
        )
        self.assertTrue(result["quorum_evidence_verified"])
        self.assertEqual(result["prevote_certificate"]["valid_votes"], 3)
        self.assertEqual(result["precommit_certificate"]["valid_votes"], 3)
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])

    def test_stage_rejects_missing_quorum_and_mixed_phase_votes(self):
        block = self.block()
        with self.assertRaisesRegex(V4PipelineError, "quorum"):
            stage_certified_genesis_child_block_v4(
                self.manifest, block,
                self.votes(block, "PREVOTE", count=2),
                self.votes(block, "PRECOMMIT"), self.validators,
                validator_set_epoch=4, round_number=0,
            )
        with self.assertRaisesRegex(V4PipelineError, "phase"):
            stage_certified_genesis_child_block_v4(
                self.manifest, block,
                self.votes(block, "PRECOMMIT"),
                self.votes(block, "PRECOMMIT"), self.validators,
                validator_set_epoch=4, round_number=0,
            )

    def test_certified_pipeline_stages_second_block_from_validated_parent_state(self):
        first_block = self.block()
        first = stage_certified_genesis_child_block_v4(
            self.manifest, first_block,
            self.votes(first_block, "PREVOTE"),
            self.votes(first_block, "PRECOMMIT"), self.validators,
            validator_set_epoch=4, round_number=0,
        )
        transaction = build_signed_transfer_v4(
            self.alice_key, recipient=self.bob, amount="25", nonce="1",
        )
        second_block = self.block(
            height=2, parent_hash=first_block["block_hash"],
            transactions=[transaction],
        )
        second = stage_certified_block_v4(
            second_block, first["candidate_state"],
            self.votes(second_block, "PREVOTE"),
            self.votes(second_block, "PRECOMMIT"), self.validators,
            expected_height=2, expected_parent_hash=first_block["block_hash"],
            validator_set_epoch=4, round_number=0,
        )
        self.assertEqual(second["height"], 2)
        self.assertEqual(second["parent_hash"], first["block_hash"])
        self.assertEqual(second["candidate_state"]["accounts"][self.alice]["balance"], "675")
        self.assertEqual(second["candidate_state"]["accounts"][self.bob]["balance"], "325")
        self.assertTrue(second["quorum_evidence_verified"])
        self.assertFalse(second["committed"])
        self.assertFalse(second["finalized"])
        with self.assertRaises(V4PipelineError):
            stage_certified_block_v4(
                second_block, first["candidate_state"],
                self.votes(second_block, "PREVOTE"),
                self.votes(second_block, "PRECOMMIT"), self.validators,
                expected_height=2, expected_parent_hash="f" * 64,
                validator_set_epoch=4, round_number=0,
            )


if __name__ == "__main__":
    unittest.main()
