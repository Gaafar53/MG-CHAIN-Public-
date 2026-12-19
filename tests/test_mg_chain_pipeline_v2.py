import copy
import base64
import hashlib
import unittest

from mg_chain_crypto import NIST256p, SigningKey, util
from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_pipeline_v2 import V2PipelineError, validate_and_stage_block_v2
from mg_chain_state_v2 import build_block_v2, transaction_id_v2
import mg_chain_consensus_votes_v2 as votes_v2


class V2PipelineTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.validators = {
            validator_id_v2(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.proposer = next(iter(self.validators))
        self.parent = "a" * 64
        self.state = {
            "protocol_version": 2,
            "accounts": {
                "mg1-alice": {"balance": str(5 * 10**18), "nonce": "0"},
                "mg1-bob": {"balance": "0", "nonce": "0"},
            },
            "total_supply": str(5 * 10**18),
        }
        self.block = build_block_v2(
            height=2, parent_hash=self.parent, proposer_id=self.proposer,
            transactions=[],
        )

    def votes(self):
        result = []
        for key in self.keys[:3]:
            identity = validator_id_v2(key.get_verifying_key().to_der())
            vote = {
                "network": "MG-CHAIN", "chain_id": 7737005,
                "protocol_version": 2, "height": 2, "round": 0,
                "phase": "PREVOTE", "block_hash": self.block["block_hash"],
                "parent_hash": self.parent, "validator_id": identity,
            }
            vote["signature"] = base64.b64encode(key.sign(
                votes_v2._payload(vote), hashfunc=hashlib.sha256,
                sigencode=util.sigencode_der,
            )).decode("ascii")
            result.append(vote)
        return result

    def run_pipeline(self, votes=None, state=None):
        return validate_and_stage_block_v2(
            self.block, self.votes() if votes is None else votes,
            self.validators, self.state if state is None else state,
            expected_height=2, expected_parent_hash=self.parent, round_number=0,
        )

    def test_large_base_unit_transfer_is_staged(self):
        payload = {
            "sender": "mg1-alice", "recipient": "mg1-bob",
            "amount": str(10**18), "nonce": "1",
        }
        self.block = build_block_v2(
            height=2, parent_hash=self.parent, proposer_id=self.proposer,
            transactions=[{
                "tx_id": transaction_id_v2("transfer", payload),
                "type": "transfer", "payload": payload,
            }],
        )
        result = self.run_pipeline()
        self.assertEqual(
            result["candidate_state"]["accounts"]["mg1-bob"]["balance"],
            str(10**18),
        )
        self.assertTrue(result["supply_conserved"])

    def test_valid_prevote_quorum_is_only_a_candidate(self):
        result = self.run_pipeline()
        self.assertTrue(result["valid"])
        self.assertTrue(result["staged"])
        self.assertEqual(result["certificate"]["valid_votes"], 3)
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["canonical_chain_changed"])

    def test_insufficient_quorum_rejected(self):
        with self.assertRaisesRegex(V2PipelineError, "Insufficient"):
            self.run_pipeline(self.votes()[:2])

    def test_vote_for_different_block_rejected(self):
        votes = self.votes()
        votes[0]["block_hash"] = "b" * 64
        with self.assertRaises(V2PipelineError):
            self.run_pipeline(votes)

    def test_unconfigured_proposer_rejected(self):
        self.block = build_block_v2(
            height=2, parent_hash=self.parent, proposer_id="mgp1-" + "f" * 64,
            transactions=[],
        )
        with self.assertRaisesRegex(V2PipelineError, "proposer"):
            self.run_pipeline()

    def test_state_is_not_mutated_on_staging(self):
        original = copy.deepcopy(self.state)
        self.run_pipeline()
        self.assertEqual(self.state, original)


    def test_duplicate_prevote_signer_rejected(self):
        votes = self.votes()
        votes[1] = copy.deepcopy(votes[0])
        with self.assertRaisesRegex(V2PipelineError, "Duplicate"):
            self.run_pipeline(votes)

    def test_vote_from_wrong_chain_is_rejected(self):
        votes = self.votes()
        votes[0]["chain_id"] = 7777
        with self.assertRaisesRegex(V2PipelineError, "network, chain"):
            self.run_pipeline(votes)

    def test_vote_from_wrong_protocol_version_is_rejected(self):
        votes = self.votes()
        votes[0]["protocol_version"] = 1
        with self.assertRaisesRegex(V2PipelineError, "protocol version"):
            self.run_pipeline(votes)

    def test_invalid_execution_does_not_mutate_original_state(self):
        payload = {
            "sender": "mg1-alice", "recipient": "mg1-bob",
            "amount": str(6 * 10**18), "nonce": "1",
        }
        self.block = build_block_v2(
            height=2, parent_hash=self.parent, proposer_id=self.proposer,
            transactions=[{
                "tx_id": transaction_id_v2("transfer", payload),
                "type": "transfer", "payload": payload,
            }],
        )
        original = copy.deepcopy(self.state)
        with self.assertRaises(V2PipelineError):
            self.run_pipeline()
        self.assertEqual(self.state, original)


if __name__ == "__main__":
    unittest.main()
