import copy
import unittest

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_block import _block_hash_fields, transaction_id
from mg_chain_certificate import sign_vote, validator_id
from mg_chain_pipeline import PipelineError, validate_and_stage_block


class MGChainPipelineTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.validators = {
            validator_id(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.proposer = next(iter(self.validators))
        self.parent = "a" * 64
        self.state = {
            "accounts": {
                "mg1-alice": {"balance": 1000, "nonce": 0},
                "mg1-bob": {"balance": 250, "nonce": 0},
            },
            "total_supply": 1250,
        }
        self.block = {
            "network": "MG-CHAIN",
            "chain_id": 7737005,
            "height": 2,
            "parent_hash": self.parent,
            "proposer_id": self.proposer,
            "transactions": [],
        }
        self.block["block_hash"] = _block_hash_fields(self.block)

    def votes(self):
        return [
            sign_vote(
                key, height=2, round_number=0,
                block_hash=self.block["block_hash"], parent_hash=self.parent,
            )
            for key in self.keys[:3]
        ]

    def run_pipeline(self, votes=None, state=None):
        return validate_and_stage_block(
            self.block, self.votes() if votes is None else votes,
            self.validators, self.state if state is None else state,
            expected_height=2, expected_parent_hash=self.parent, round_number=0,
        )

    def test_valid_certificate_and_block_produce_staged_candidate_only(self):
        result = self.run_pipeline()
        self.assertTrue(result["valid"])
        self.assertTrue(result["staged"])
        self.assertEqual(result["certificate"]["valid_votes"], 3)
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["persisted"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_transfer_executes_only_in_candidate_state(self):
        payload = {
            "sender": "mg1-alice", "recipient": "mg1-bob",
            "amount": 100, "nonce": 1,
        }
        self.block["transactions"] = [{
            "type": "transfer", "payload": payload,
            "tx_id": transaction_id("transfer", payload),
        }]
        self.block["block_hash"] = _block_hash_fields(self.block)
        result = self.run_pipeline()
        self.assertEqual(result["candidate_state"]["accounts"]["mg1-alice"]["balance"], 900)
        self.assertEqual(result["candidate_state"]["accounts"]["mg1-bob"]["balance"], 350)
        self.assertTrue(result["supply_conserved"])
        self.assertEqual(self.state["accounts"]["mg1-alice"]["balance"], 1000)

    def test_insufficient_quorum_rejected(self):
        with self.assertRaisesRegex(PipelineError, "Insufficient validator quorum"):
            self.run_pipeline(self.votes()[:2])

    def test_vote_for_different_block_rejected(self):
        votes = self.votes()
        votes[0]["block_hash"] = "b" * 64
        with self.assertRaises(PipelineError):
            self.run_pipeline(votes)

    def test_unconfigured_proposer_rejected(self):
        self.block["proposer_id"] = "mgp1-" + "f" * 64
        self.block["block_hash"] = _block_hash_fields(self.block)
        with self.assertRaisesRegex(PipelineError, "proposer"):
            self.run_pipeline()

    def test_bad_state_transition_rejects_candidate(self):
        original = copy.deepcopy(self.state)
        payload = {
            "sender": "mg1-alice", "recipient": "mg1-bob",
            "amount": 5000, "nonce": 1,
        }
        self.block["transactions"] = [{
            "type": "transfer", "payload": payload,
            "tx_id": transaction_id("transfer", payload),
        }]
        self.block["block_hash"] = _block_hash_fields(self.block)
        with self.assertRaisesRegex(PipelineError, "Insufficient"):
            self.run_pipeline()
        self.assertEqual(self.state, original)


if __name__ == "__main__":
    unittest.main()
