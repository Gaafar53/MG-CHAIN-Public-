import base64
import hashlib
import multiprocessing
import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey, util

from mg_chain_consensus_votes_v2 import (
    V2PrevoteJournal, V2VoteError, _payload, validator_id_v2, verify_v2_vote,
)


def _concurrent_sign_worker(path, public_keys, secret, block_hash, result_queue):
    """Run one independent process against the same durable vote slot."""
    key = SigningKey.from_string(secret, curve=NIST256p)
    try:
        journal = V2PrevoteJournal(path, public_keys)
        vote = journal.sign_prevote_once(
            key, height=90, round_number=4,
            block_hash=block_hash, parent_hash="d" * 64,
        )
        result_queue.put(("ok", vote["block_hash"]))
    except Exception as error:
        result_queue.put(("error", str(error)))


class V2PrevoteJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.keys = [SigningKey.from_secret_exponent(i, curve=NIST256p) for i in range(1, 5)]
        self.public = {
            validator_id_v2(key.get_verifying_key().to_der()): key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.path = str(Path(self.temp.name) / "v2-votes.sqlite")
        self.journal = V2PrevoteJournal(self.path, self.public)
        self.block = "a" * 64
        self.parent = "b" * 64

    def tearDown(self):
        self.temp.cleanup()

    def test_signs_and_verifies_protocol_v2_prevote(self):
        vote = self.journal.sign_prevote_once(
            self.keys[0], height=1, round_number=0,
            block_hash=self.block, parent_hash=self.parent,
        )
        self.assertEqual(vote["protocol_version"], 2)
        self.assertTrue(verify_v2_vote(vote, self.public[vote["validator_id"]]))

    def test_exact_retry_returns_persisted_vote_after_restart(self):
        first = self.journal.sign_prevote_once(
            self.keys[0], height=3, round_number=2,
            block_hash=self.block, parent_hash=self.parent,
        )
        restored = V2PrevoteJournal(self.path, self.public)
        second = restored.sign_prevote_once(
            self.keys[0], height=3, round_number=2,
            block_hash=self.block, parent_hash=self.parent,
        )
        self.assertEqual(first, second)

    def test_conflicting_vote_remains_refused_after_journal_restart(self):
        first = self.journal.sign_prevote_once(
            self.keys[0], height=31, round_number=2,
            block_hash=self.block, parent_hash=self.parent,
        )
        restored = V2PrevoteJournal(self.path, self.public)
        with self.assertRaisesRegex(V2VoteError, "Conflicting"):
            restored.sign_prevote_once(
                self.keys[0], height=31, round_number=2,
                block_hash="c" * 64, parent_hash=self.parent,
            )
        self.assertEqual(
            restored.sign_prevote_once(
                self.keys[0], height=31, round_number=2,
                block_hash=self.block, parent_hash=self.parent,
            ),
            first,
        )

    def test_conflicting_vote_in_same_slot_is_refused(self):
        self.journal.sign_prevote_once(
            self.keys[0], height=4, round_number=1,
            block_hash=self.block, parent_hash=self.parent,
        )
        with self.assertRaisesRegex(V2VoteError, "Conflicting"):
            self.journal.sign_prevote_once(
                self.keys[0], height=4, round_number=1,
                block_hash="c" * 64, parent_hash=self.parent,
            )

    def test_v1_or_mutated_protocol_vote_is_rejected(self):
        vote = self.journal.sign_prevote_once(
            self.keys[0], height=5, round_number=0,
            block_hash=self.block, parent_hash=self.parent,
        )
        vote["protocol_version"] = 1
        with self.assertRaises(V2VoteError):
            verify_v2_vote(vote, self.public[vote["validator_id"]])

    def test_two_processes_cannot_sign_conflicting_votes_in_same_slot(self):
        context = multiprocessing.get_context("spawn")
        results = context.Queue()
        args = (self.path, self.public, self.keys[0].to_string())
        processes = [
            context.Process(target=_concurrent_sign_worker,
                            args=(*args, block_hash, results))
            for block_hash in ("e" * 64, "f" * 64)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(20)
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join()
                self.fail("Concurrent PREVOTE process timed out")
            self.assertEqual(process.exitcode, 0)
        outcomes = [results.get(timeout=5) for _ in processes]
        self.assertEqual(sum(item[0] == "ok" for item in outcomes), 1)
        self.assertEqual(sum(item[0] == "error" and "Conflicting" in item[1]
                             for item in outcomes), 1)

    def _make_quorum(self, *, height, round_number, block_hash):
        return [
            self.journal.sign_prevote_once(
                key, height=height, round_number=round_number,
                block_hash=block_hash, parent_hash=self.parent,
            )
            for key in self.keys[:3]
        ]

    def test_matching_prevote_quorum_persists_lock_across_restart(self):
        proof = self._make_quorum(
            height=20, round_number=1, block_hash=self.block,
        )
        lock = self.journal.apply_prevote_quorum_lock(
            proof, height=20, round_number=1,
            block_hash=self.block, parent_hash=self.parent,
        )
        self.assertTrue(lock["locked"])
        self.assertEqual(lock["round"], 1)
        restored = V2PrevoteJournal(self.path, self.public)
        self.assertEqual(restored.get_lock(20), lock)

    def test_restored_lock_still_refuses_conflicting_higher_round_proof(self):
        proof = self._make_quorum(
            height=32, round_number=0, block_hash=self.block,
        )
        self.journal.apply_prevote_quorum_lock(
            proof, height=32, round_number=0,
            block_hash=self.block, parent_hash=self.parent,
        )
        restored = V2PrevoteJournal(self.path, self.public)
        with self.assertRaisesRegex(V2VoteError, "durable V2 height lock"):
            restored.sign_prevote_once(
                self.keys[0], height=32, round_number=1,
                block_hash="c" * 64, parent_hash=self.parent,
            )
        self.assertEqual(restored.get_lock(32)["block_hash"], self.block)

    def test_durable_lock_refuses_conflicting_prevote_in_later_round(self):
        proof = self._make_quorum(
            height=21, round_number=0, block_hash=self.block,
        )
        self.journal.apply_prevote_quorum_lock(
            proof, height=21, round_number=0,
            block_hash=self.block, parent_hash=self.parent,
        )
        with self.assertRaisesRegex(V2VoteError, "durable V2 height lock"):
            self.journal.sign_prevote_once(
                self.keys[0], height=21, round_number=1,
                block_hash="c" * 64, parent_hash=self.parent,
            )

    def test_lock_rejects_duplicate_or_insufficient_quorum(self):
        proof = self._make_quorum(
            height=22, round_number=0, block_hash=self.block,
        )
        with self.assertRaisesRegex(V2VoteError, "Duplicate"):
            self.journal.apply_prevote_quorum_lock(
                [proof[0], proof[0], proof[1]], height=22, round_number=0,
                block_hash=self.block, parent_hash=self.parent,
            )
        with self.assertRaisesRegex(V2VoteError, "quorum"):
            self.journal.apply_prevote_quorum_lock(
                proof[:2], height=22, round_number=0,
                block_hash=self.block, parent_hash=self.parent,
            )

    def test_lock_never_unlocks_for_conflicting_higher_round_proof(self):
        first = self._make_quorum(
            height=23, round_number=0, block_hash=self.block,
        )
        self.journal.apply_prevote_quorum_lock(
            first, height=23, round_number=0,
            block_hash=self.block, parent_hash=self.parent,
        )
        # Model externally received, validly signed votes from a conflicting
        # quorum. Local journal signers correctly refuse to create these.
        conflicting = []
        for key in self.keys[:3]:
            unsigned = {
                "network": "MG-CHAIN", "chain_id": 7737005,
                "protocol_version": 2, "height": 23, "round": 1,
                "phase": "PREVOTE", "block_hash": "c" * 64,
                "parent_hash": self.parent,
                "validator_id": validator_id_v2(key.get_verifying_key().to_der()),
            }
            vote = dict(unsigned)
            vote["signature"] = base64.b64encode(key.sign(
                _payload(unsigned), hashfunc=hashlib.sha256,
                sigencode=util.sigencode_der,
            )).decode("ascii")
            conflicting.append(vote)
        with self.assertRaisesRegex(V2VoteError, "cannot replace"):
            self.journal.apply_prevote_quorum_lock(
                conflicting, height=23, round_number=1,
                block_hash="c" * 64, parent_hash=self.parent,
            )
        self.assertEqual(self.journal.get_lock(23)["block_hash"], self.block)

    def test_precommit_signing_is_disabled(self):
        with self.assertRaisesRegex(V2VoteError, "disabled"):
            self.journal.sign_precommit()


if __name__ == "__main__":
    unittest.main()
