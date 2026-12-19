import threading
import unittest

from mg_chain_checkpoint_record_v2 import (
    V2CheckpointRecordError,
    canonical_checkpoint_record_bytes_v2,
    checkpoint_record_hash_v2,
)
from mg_chain_checkpoint_provider_v2 import (
    V2CheckpointConflict,
    V2CheckpointProviderError,
    advance_checkpoint_v2,
)


class FakeProviderForContractTests:
    """Test double only; in-memory state is NOT rollback resistant or authenticated."""

    def __init__(self, barrier=None):
        self.current = None
        self.lock = threading.Lock()
        self.barrier = barrier
        self.append_count = 0

    def read_current_authenticated(self):
        with self.lock:
            return self.current

    def compare_and_append_authenticated(
        self, *, expected_sequence, expected_record_hash, next_record_bytes,
    ):
        if self.barrier is not None:
            self.barrier.wait(timeout=3)
        with self.lock:
            if self.current is None:
                matches = expected_sequence is None and expected_record_hash is None
            else:
                from mg_chain_checkpoint_record_v2 import parse_checkpoint_record_json_v2
                current = parse_checkpoint_record_json_v2(
                    self.current, expected_chain_id=7737005,
                    expected_genesis_hash="a" * 64,
                )
                actual_hash = checkpoint_record_hash_v2(
                    current, expected_chain_id=7737005,
                    expected_genesis_hash="a" * 64,
                )
                matches = (
                    expected_sequence == current["sequence"]
                    and expected_record_hash == actual_hash
                )
            if not matches:
                return False
            self.current = bytes(next_record_bytes)
            self.append_count += 1
            return True




class ForcedConflictProvider:
    """Simulates another writer winning after read and before compare-and-append."""

    def __init__(self, current, competing_record):
        self.current = current
        self.competing_record = competing_record

    def read_current_authenticated(self):
        return self.current

    def compare_and_append_authenticated(
        self, *, expected_sequence, expected_record_hash, next_record_bytes,
    ):
        self.current = self.competing_record
        return False

class FailingProvider:
    def read_current_authenticated(self):
        raise OSError("provider offline")

    def compare_and_append_authenticated(self, **kwargs):
        raise AssertionError("append must not run after read failure")


class V2CheckpointProviderContractTests(unittest.TestCase):
    def setUp(self):
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.bootstrap = {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "height": 0,
            "block_hash": None,
            "sequence": 0,
            "previous_record_hash": None,
        }
        self.provider = FakeProviderForContractTests()

    def record(self, previous, *, height, block_hash):
        return {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "height": height,
            "block_hash": block_hash,
            "sequence": previous["sequence"] + 1,
            "previous_record_hash": checkpoint_record_hash_v2(
                previous, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        }

    def advance(self, record, provider=None):
        return advance_checkpoint_v2(
            self.provider if provider is None else provider,
            record, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_bootstrap_requires_empty_provider_and_confirms_atomic_append(self):
        result = self.advance(self.bootstrap)
        self.assertTrue(result["provider_append_confirmed"])
        self.assertEqual(result["sequence"], 0)
        self.assertEqual(result["height"], 0)
        self.assertFalse(result["finalized"])
        self.assertEqual(self.provider.append_count, 1)

    def test_uninitialized_provider_rejects_non_bootstrap_record(self):
        invalid = self.record(self.bootstrap, height=1, block_hash="b" * 64)
        with self.assertRaisesRegex(V2CheckpointRecordError, "bootstrap"):
            self.advance(invalid)
        self.assertEqual(self.provider.append_count, 0)

    def test_successor_uses_expected_sequence_and_hash(self):
        self.advance(self.bootstrap)
        next_record = self.record(self.bootstrap, height=1, block_hash="b" * 64)
        result = self.advance(next_record)
        self.assertEqual(result["height"], 1)
        self.assertEqual(result["sequence"], 1)
        self.assertEqual(self.provider.append_count, 2)

    def test_rejects_skipped_block_height(self):
        self.advance(self.bootstrap)
        skipped = self.record(self.bootstrap, height=2, block_hash="c" * 64)
        with self.assertRaisesRegex(V2CheckpointRecordError, "exactly one"):
            self.advance(skipped)
        self.assertEqual(self.provider.append_count, 1)

    def test_rejects_stale_compare_and_append(self):
        current = canonical_checkpoint_record_bytes_v2(
            self.bootstrap, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        winning = self.record(self.bootstrap, height=1, block_hash="c" * 64)
        competing = canonical_checkpoint_record_bytes_v2(
            winning, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        stale = self.record(self.bootstrap, height=1, block_hash="b" * 64)
        provider = ForcedConflictProvider(current, competing)
        with self.assertRaises(V2CheckpointConflict):
            self.advance(stale, provider=provider)
        self.assertEqual(provider.current, competing)

    def test_provider_read_failure_fails_closed(self):
        with self.assertRaises(V2CheckpointProviderError):
            self.advance(self.bootstrap, provider=FailingProvider())

    def test_provider_malformed_current_record_fails_closed(self):
        self.provider.current = b'{"broken":true}'
        next_record = self.record(self.bootstrap, height=1, block_hash="b" * 64)
        with self.assertRaises(V2CheckpointRecordError):
            self.advance(next_record)
        self.assertEqual(self.provider.append_count, 0)

    def test_concurrent_writers_only_one_compare_and_append_wins(self):
        self.advance(self.bootstrap)
        barrier = threading.Barrier(2)
        self.provider.barrier = barrier
        next_record = self.record(self.bootstrap, height=1, block_hash="b" * 64)
        outcomes = []
        outcome_lock = threading.Lock()

        def writer():
            try:
                result = self.advance(next_record)
                value = ("ok", result["sequence"])
            except V2CheckpointConflict:
                value = ("conflict", None)
            except Exception as error:  # pragma: no cover - diagnostic path
                value = ("error", type(error).__name__)
            with outcome_lock:
                outcomes.append(value)

        threads = [threading.Thread(target=writer) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(sorted(value[0] for value in outcomes), ["conflict", "ok"])
        self.assertEqual(self.provider.append_count, 2)


if __name__ == "__main__":
    unittest.main()
