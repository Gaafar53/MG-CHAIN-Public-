import unittest

from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError
from mg_chain_checkpoint_record_v2 import (
    canonical_checkpoint_record_bytes_v2,
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
)
from mg_chain_external_head_pin_provider_v2 import (
    advance_external_head_pin_v2,
    external_head_pin_hash_v2,
    verify_checkpoint_history_against_pin_provider_v2,
)

CHAIN_ID = 7737005
GENESIS = "a" * 64


class MemoryPinProvider:
    """Test fake only; not durable, independent, or rollback-resistant."""
    def __init__(self):
        self.current = None
        self.fail_read = False
        self.force_conflict = False
        self.corrupt_readback = False

    def read_current_pin_authenticated(self):
        if self.fail_read:
            raise OSError("offline")
        if self.corrupt_readback:
            return dict(self.current, record_hash="f" * 64) if self.current else None
        return None if self.current is None else dict(self.current)

    def compare_and_advance_pin_authenticated(
        self, *, expected_sequence, expected_pin_hash, next_pin,
    ):
        if self.force_conflict:
            return False
        if self.current is None:
            if expected_sequence is not None or expected_pin_hash is not None:
                return False
        else:
            if self.current["sequence"] != expected_sequence:
                return False
            if external_head_pin_hash_v2(
                self.current, expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            ) != expected_pin_hash:
                return False
        self.current = dict(next_pin)
        return True


class MemoryCheckpointProvider:
    def __init__(self, history):
        self.history = tuple(history)

    def read_history_authenticated(self):
        return self.history


def make_pin(sequence, record_hash):
    return {
        "chain_id": CHAIN_ID,
        "genesis_hash": GENESIS,
        "sequence": sequence,
        "record_hash": record_hash,
    }


def make_records():
    bootstrap = {
        "schema_version": 1, "chain_id": CHAIN_ID,
        "genesis_hash": GENESIS, "height": 0,
        "block_hash": None, "sequence": 0,
        "previous_record_hash": None,
    }
    successor = {
        "schema_version": 1, "chain_id": CHAIN_ID,
        "genesis_hash": GENESIS, "height": 1,
        "block_hash": "b" * 64, "sequence": 1,
        "previous_record_hash": checkpoint_record_hash_v2(
            bootstrap, expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        ),
    }
    return (
        canonical_checkpoint_record_bytes_v2(
            bootstrap, expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        ),
        canonical_checkpoint_record_bytes_v2(
            successor, expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        ),
    )


class ExternalHeadPinProviderTests(unittest.TestCase):
    def setUp(self):
        self.provider = MemoryPinProvider()
        self.records = make_records()
        self.record_objects = tuple(
            parse_checkpoint_record_json_v2(
                raw, expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            ) for raw in self.records
        )
        bootstrap = make_pin(
            0,
            checkpoint_record_hash_v2(
                self.record_objects[0], expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            ),
        )
        self.bootstrap = bootstrap

    def advance(self, pin):
        return advance_external_head_pin_v2(
            self.provider, pin,
            expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        )

    def test_bootstrap_and_successor_advance_with_authenticated_readback(self):
        first = self.advance(self.bootstrap)
        self.assertEqual(first["status"], "ADVANCED")
        successor = make_pin(
            1,
            checkpoint_record_hash_v2(
                self.record_objects[1], expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            ),
        )
        second = self.advance(successor)
        self.assertEqual(second["status"], "ADVANCED")
        self.assertEqual(self.provider.current, successor)
        self.assertFalse(second["rollback_resistant"])
        self.assertFalse(second["finalized"])

    def test_exact_retry_is_idempotent(self):
        self.advance(self.bootstrap)
        self.assertEqual(self.advance(self.bootstrap)["status"], "ALREADY_CURRENT")

    def test_uninitialized_provider_rejects_nonzero_bootstrap(self):
        with self.assertRaisesRegex(V2CheckpointProviderError, "bootstrap sequence zero"):
            self.advance(make_pin(1, "b" * 64))

    def test_sequence_gap_is_rejected(self):
        self.advance(self.bootstrap)
        with self.assertRaisesRegex(V2CheckpointProviderError, "exactly one sequence"):
            self.advance(make_pin(2, "c" * 64))

    def test_cas_conflict_fails_closed(self):
        self.provider.force_conflict = True
        with self.assertRaisesRegex(V2CheckpointProviderError, "conflict"):
            self.advance(self.bootstrap)

    def test_read_outage_fails_closed(self):
        self.provider.fail_read = True
        with self.assertRaisesRegex(V2CheckpointProviderError, "Could not authenticate/read"):
            self.advance(self.bootstrap)

    def test_readback_mismatch_fails_closed(self):
        self.provider.corrupt_readback = True
        with self.assertRaisesRegex(V2CheckpointProviderError, "read-back does not match"):
            self.advance(self.bootstrap)

    def test_history_verification_uses_independent_pin_provider(self):
        self.advance(self.bootstrap)
        checkpoint_provider = MemoryCheckpointProvider((self.records[0],))
        result = verify_checkpoint_history_against_pin_provider_v2(
            checkpoint_provider, self.provider,
            expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        )
        self.assertTrue(result["external_head_pin_matched"])
        self.assertTrue(result["pin_provider_authenticated_read"])
        self.assertFalse(result["pin_provider_independence_established"])
        self.assertFalse(result["rollback_resistant"])

    def test_stale_checkpoint_history_rejected_against_advanced_pin(self):
        self.advance(self.bootstrap)
        successor = make_pin(
            1,
            checkpoint_record_hash_v2(
                self.record_objects[1], expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            ),
        )
        self.advance(successor)
        with self.assertRaisesRegex(V2CheckpointProviderError, "history length"):
            verify_checkpoint_history_against_pin_provider_v2(
                MemoryCheckpointProvider((self.records[0],)),
                self.provider, expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            )

    def test_pin_provider_uninitialized_fails_closed(self):
        with self.assertRaisesRegex(V2CheckpointProviderError, "not bootstrapped"):
            verify_checkpoint_history_against_pin_provider_v2(
                MemoryCheckpointProvider((self.records[0],)),
                self.provider, expected_chain_id=CHAIN_ID,
                expected_genesis_hash=GENESIS,
            )


if __name__ == "__main__":
    unittest.main()
