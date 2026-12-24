import concurrent.futures
import json
import os
import sqlite3
import tempfile
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v4 import validator_id_v4
from mg_chain_vote_store_v4 import V4VoteJournal, V4VoteStoreError


class V4VoteJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "v4-votes.sqlite")
        self.keys = [SigningKey.from_secret_exponent(i + 200, curve=NIST256p)
                     for i in range(4)]
        self.public = {
            validator_id_v4(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.signer = self.keys[0]
        self.journal = V4VoteJournal(
            self.path, self.signer, self.public, validator_set_epoch=2,
        )
        self.target = {
            "height": 9, "round_number": 0, "phase": "PREVOTE",
            "block_hash": "a" * 64, "parent_hash": "b" * 64,
        }

    def tearDown(self):
        self.temp.cleanup()

    def vote(self, journal=None, **overrides):
        target = dict(self.target)
        target.update(overrides)
        return (journal or self.journal).sign_and_store_vote(**target)

    def test_vote_is_durable_before_return_and_recovers_after_restart(self):
        first = self.vote()
        self.assertTrue(first["created"])
        self.assertTrue(first["durable"])
        reopened = V4VoteJournal(
            self.path, self.signer, self.public, validator_set_epoch=2,
        )
        recovered = reopened.list_verified_votes()
        self.assertEqual(recovered, [first["vote"]])
        repeated = self.vote(reopened)
        self.assertFalse(repeated["created"])
        self.assertEqual(repeated["vote"], first["vote"])
        self.assertTrue(reopened.integrity_check()["ok"])

    def test_conflicting_target_or_round_is_refused_for_same_height_phase(self):
        self.vote()
        with self.assertRaisesRegex(V4VoteStoreError, "Conflicting V4 vote"):
            self.vote(block_hash="c" * 64)
        with self.assertRaisesRegex(V4VoteStoreError, "Conflicting V4 vote"):
            self.vote(round_number=1)

    def test_other_phase_can_be_recorded_but_target_must_remain_valid(self):
        prevote = self.vote()
        precommit = self.vote(phase="PRECOMMIT")
        self.assertEqual(prevote["vote"]["phase"], "PREVOTE")
        self.assertEqual(precommit["vote"]["phase"], "PRECOMMIT")
        self.assertEqual(len(self.journal.list_verified_votes()), 2)

    def test_concurrent_same_target_requests_return_one_durable_vote(self):
        second = V4VoteJournal(
            self.path, self.signer, self.public, validator_set_epoch=2,
        )
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.vote, journal) for journal in
                       (self.journal, second)]
            results = [future.result(timeout=10) for future in futures]
        self.assertEqual(results[0]["vote"], results[1]["vote"])
        self.assertEqual(sum(result["created"] for result in results), 1)
        self.assertEqual(len(self.journal.list_verified_votes()), 1)

    def test_tampered_row_is_rejected_during_recovery(self):
        self.vote()
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT vote_json FROM v4_validator_votes").fetchone()
            altered = json.loads(row[0])
            altered["block_hash"] = "f" * 64
            db.execute(
                "UPDATE v4_validator_votes SET vote_json=?",
                (json.dumps(altered, sort_keys=True, separators=(",", ":")),),
            )
        with self.assertRaisesRegex(V4VoteStoreError, "recovery|metadata"):
            self.journal.list_verified_votes()

    def test_rejects_memory_store_and_nonmember_local_key(self):
        with self.assertRaisesRegex(V4VoteStoreError, "durable"):
            V4VoteJournal(":memory:", self.signer, self.public,
                          validator_set_epoch=2)
        outsider = SigningKey.from_secret_exponent(999, curve=NIST256p)
        with self.assertRaisesRegex(V4VoteStoreError, "not in the V4 validator set"):
            V4VoteJournal(self.path, outsider, self.public,
                          validator_set_epoch=2)


if __name__ == "__main__":
    unittest.main()
