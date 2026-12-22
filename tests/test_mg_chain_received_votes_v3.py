import sqlite3
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import create_vote_v3, validator_id_v3
from mg_chain_received_votes_v3 import (
    V3ReceivedVoteStore, ReceivedVoteV3Error,
)


class ReceivedVotesV3Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.public = {
            validator_id_v3(key.get_verifying_key().to_der()):
            key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.path = self.root / "votes.sqlite"
        self.store = V3ReceivedVoteStore(
            self.path, self.public, validator_set_epoch=7
        )
        self.target = {
            "height": 12,
            "round_number": 0,
            "phase": "PRECOMMIT",
            "block_hash": "a" * 64,
            "parent_hash": "b" * 64,
        }

    def tearDown(self):
        self.tmp.cleanup()

    def make_vote(self, index=0, **overrides):
        target = dict(self.target)
        target.update(overrides)
        return create_vote_v3(
            self.keys[index], self.public,
            validator_set_epoch=7, **target,
        )

    def test_valid_vote_is_persisted_and_reverified(self):
        vote = self.make_vote()
        result = self.store.add_vote(vote)
        self.assertTrue(result["accepted"])
        self.assertFalse(result["duplicate"])
        self.assertEqual(
            len(self.store.get_votes(**self.target)), 1
        )

    def test_exact_duplicate_is_idempotent(self):
        vote = self.make_vote()
        self.assertFalse(self.store.add_vote(vote)["duplicate"])
        self.assertTrue(self.store.add_vote(vote)["duplicate"])
        self.assertEqual(len(self.store.get_votes(**self.target)), 1)

    def test_conflicting_vote_in_same_validator_slot_is_rejected(self):
        self.store.add_vote(self.make_vote())
        conflict = self.make_vote(block_hash="c" * 64)
        with self.assertRaises(ReceivedVoteV3Error):
            self.store.add_vote(conflict)

    def test_invalid_signature_is_rejected(self):
        vote = self.make_vote()
        vote["signature"] = "AAAA"
        with self.assertRaises(ReceivedVoteV3Error):
            self.store.add_vote(vote)

    def test_unknown_validator_is_rejected(self):
        vote = self.make_vote()
        vote["validator_id"] = "mgp1-" + "0" * 64
        with self.assertRaises(ReceivedVoteV3Error):
            self.store.add_vote(vote)

    def test_wrong_epoch_is_rejected(self):
        vote = create_vote_v3(
            self.keys[0], self.public, validator_set_epoch=8,
            **self.target,
        )
        with self.assertRaises(ReceivedVoteV3Error):
            self.store.add_vote(vote)

    def test_reopen_preserves_votes(self):
        self.store.add_vote(self.make_vote())
        reopened = V3ReceivedVoteStore(
            self.path, self.public, validator_set_epoch=7
        )
        self.assertEqual(len(reopened.get_votes(**self.target)), 1)

    def test_multiple_authenticated_relays_are_attributed(self):
        vote = self.make_vote()
        peer_a = validator_id_v3(self.keys[1].get_verifying_key().to_der())
        peer_b = validator_id_v3(self.keys[2].get_verifying_key().to_der())

        self.store.add_vote(vote, authenticated_peer_id=peer_a)
        result = self.store.add_vote(
            vote, authenticated_peer_id=peer_b
        )
        self.assertTrue(result["duplicate"])
        self.assertEqual(
            self.store.get_source_peer_ids(
                validator_id=vote["validator_id"],
                height=vote["height"],
                round_number=vote["round"],
                phase=vote["phase"],
            ),
            sorted([peer_a, peer_b]),
        )

    def test_malformed_source_peer_id_is_rejected(self):
        with self.assertRaises(ReceivedVoteV3Error):
            self.store.add_vote(
                self.make_vote(), authenticated_peer_id="not-a-peer"
            )

    def test_corrupt_stored_vote_is_rejected_on_read(self):
        self.store.add_vote(self.make_vote())
        with sqlite3.connect(self.path) as db:
            db.execute(
                """UPDATE received_phase_votes_v3
                   SET vote_json=? WHERE validator_id=?""",
                (b"not-json", self.make_vote()["validator_id"]),
            )
        with self.assertRaises(ReceivedVoteV3Error):
            self.store.get_votes(**self.target)


if __name__ == "__main__":
    unittest.main()
