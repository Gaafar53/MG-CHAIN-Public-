import unittest

from mg_chain_checkpoint_record_v2 import (
    canonical_checkpoint_record_bytes_v2,
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
)
from mg_chain_checkpoint_witness_advancement_v2 import (
    advance_checkpoint_witnesses_v2,
    reconcile_checkpoint_witness_advancement_v2,
)


class FakeWitness:
    """Test-only mutable witness; no authentication or rollback protection."""

    def __init__(self, raw=None, behavior=None):
        self.raw = raw
        self.behavior = behavior
        self.append_calls = 0

    def read_current_authenticated(self):
        if self.behavior == "read_error":
            raise OSError("offline")
        return self.raw

    def compare_and_append_authenticated(
        self, *, expected_sequence, expected_record_hash, next_record_bytes,
    ):
        self.append_calls += 1
        if self.behavior == "raise_before":
            raise OSError("write outcome unknown")
        if self.raw is None:
            matches = expected_sequence is None and expected_record_hash is None
        else:
            current = parse_checkpoint_record_json_v2(
                self.raw, expected_chain_id=7737005,
                expected_genesis_hash="a" * 64,
            )
            matches = (
                expected_sequence == current["sequence"]
                and expected_record_hash == checkpoint_record_hash_v2(
                    current, expected_chain_id=7737005,
                    expected_genesis_hash="a" * 64,
                )
            )
        if not matches:
            return False
        self.raw = bytes(next_record_bytes)
        if self.behavior == "persist_then_raise":
            raise OSError("response lost after durable append")
        return True


class V2MultiWitnessAdvancementTests(unittest.TestCase):
    def setUp(self):
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.bootstrap = {
            "schema_version": 1, "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash, "height": 0,
            "block_hash": None, "sequence": 0,
            "previous_record_hash": None,
        }
        self.bootstrap_raw = self.encode(self.bootstrap)
        self.next_record = {
            "schema_version": 1, "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash, "height": 1,
            "block_hash": "b" * 64, "sequence": 1,
            "previous_record_hash": checkpoint_record_hash_v2(
                self.bootstrap, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        }
        self.next_raw = self.encode(self.next_record)

    def encode(self, record):
        return canonical_checkpoint_record_bytes_v2(
            record, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def advance(self, witnesses, current=None, candidate=None):
        return advance_checkpoint_witnesses_v2(
            current, self.next_raw if candidate is None else candidate,
            witnesses, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_all_witnesses_advance_and_confirm(self):
        witnesses = [FakeWitness(self.bootstrap_raw), FakeWitness(self.bootstrap_raw)]
        result = self.advance(witnesses, current=self.bootstrap_raw)
        self.assertEqual(result["status"], "COMPLETE")
        self.assertTrue(result["append_confirmed_by_all"])
        self.assertEqual(result["writes_attempted"], 2)
        self.assertFalse(result["finalized"])
        self.assertFalse(result["independent_rollback_resistance_established"])

    def test_partial_write_is_reported_without_rollback(self):
        first = FakeWitness(self.bootstrap_raw, behavior="persist_then_raise")
        second = FakeWitness(self.bootstrap_raw)
        result = self.advance([first, second], current=self.bootstrap_raw)
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["write_outcome"], "AMBIGUOUS")
        self.assertEqual(result["writes_attempted"], 1)
        self.assertEqual(first.raw, self.next_raw)
        self.assertEqual(second.raw, self.bootstrap_raw)
        self.assertFalse(result["append_confirmed_by_all"])

    def test_preflight_disagreement_prevents_all_writes(self):
        other = dict(self.bootstrap, sequence=1, height=1,
                     block_hash="c" * 64,
                     previous_record_hash=checkpoint_record_hash_v2(
                         self.bootstrap, expected_chain_id=self.chain_id,
                         expected_genesis_hash=self.genesis_hash,
                     ))
        witnesses = [
            FakeWitness(self.bootstrap_raw),
            FakeWitness(self.encode(other)),
        ]
        with self.assertRaisesRegex(Exception, "no writes attempted"):
            self.advance(witnesses, current=self.bootstrap_raw)
        self.assertEqual([w.append_calls for w in witnesses], [0, 0])

    def test_preflight_outage_prevents_all_writes(self):
        witnesses = [FakeWitness(self.bootstrap_raw),
                     FakeWitness(behavior="read_error")]
        with self.assertRaisesRegex(Exception, "preflight read failed"):
            self.advance(witnesses, current=self.bootstrap_raw)
        self.assertEqual([w.append_calls for w in witnesses], [0, 0])

    def test_reconciliation_detects_complete_after_lost_response(self):
        witnesses = [
            FakeWitness(self.next_raw), FakeWitness(self.next_raw),
        ]
        result = reconcile_checkpoint_witness_advancement_v2(
            self.bootstrap_raw, self.next_raw, witnesses,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        self.assertEqual(result["status"], "COMPLETE")

    def test_reconciliation_detects_unknown_witness(self):
        result = reconcile_checkpoint_witness_advancement_v2(
            self.bootstrap_raw, self.next_raw,
            [FakeWitness(self.next_raw), FakeWitness(behavior="read_error")],
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertFalse(result["all_witnesses_at_candidate"])

    def test_bootstrap_requires_two_empty_witnesses(self):
        witnesses = [FakeWitness(), FakeWitness()]
        result = self.advance(witnesses, candidate=self.bootstrap_raw)
        self.assertEqual(result["status"], "COMPLETE")
        self.assertEqual(result["candidate_sequence"], 0)


if __name__ == "__main__":
    unittest.main()
