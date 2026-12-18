import unittest

from mg_chain_block import BlockValidationError, validate_block_envelope
from mg_chain_state import StateTransitionError, validate_state
from mg_chain_state_v2 import (
    V2ValidationError, build_block_v2, validate_block_v2, validate_state_v2,
)

PARENT = "a" * 64
PROPOSER = "mgp1-" + "1" * 64


class ProtocolVersionIsolationTests(unittest.TestCase):
    def test_v1_envelope_rejects_v2_block(self):
        block = build_block_v2(
            height=1, parent_hash=PARENT, proposer_id=PROPOSER,
            transactions=[],
        )
        with self.assertRaises(BlockValidationError):
            validate_block_envelope(
                block, expected_height=1, expected_parent_hash=PARENT,
            )

    def test_v2_envelope_rejects_v1_block(self):
        from mg_chain_block import BLOCK_DOMAIN, _block_hash_fields
        import hashlib
        import json

        block = {
            "network": "MG-CHAIN",
            "chain_id": 7737005,
            "height": 1,
            "parent_hash": PARENT,
            "proposer_id": PROPOSER,
            "transactions": [],
        }
        block["block_hash"] = _block_hash_fields(block)
        with self.assertRaises(V2ValidationError):
            validate_block_v2(
                block, expected_height=1, expected_parent_hash=PARENT,
            )

    def test_v1_state_validator_rejects_v2_state(self):
        state = {
            "protocol_version": 2,
            "accounts": {"mg1-alice": {"balance": "10", "nonce": "0"}},
            "total_supply": "10",
        }
        with self.assertRaises(StateTransitionError):
            validate_state(state)

    def test_v2_state_validator_rejects_v1_state(self):
        state = {
            "accounts": {"mg1-alice": {"balance": 10, "nonce": 0}},
            "total_supply": 10,
        }
        with self.assertRaises(V2ValidationError):
            validate_state_v2(state)

    def test_v1_vote_domain_is_not_v2(self):
        import mg_chain_consensus_votes as votes
        self.assertEqual(votes.PROTOCOL_VERSION, 1)
        self.assertTrue(votes.DOMAIN.startswith(b"MG-CHAIN-PHASE-VOTE-v1"))
        self.assertEqual(votes.DOMAIN[-1], 0)


if __name__ == "__main__":
    unittest.main()
