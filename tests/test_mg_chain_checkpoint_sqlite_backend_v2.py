import contextlib
import os
import shutil
import threading
import sqlite3
import tempfile
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_checkpoint_record_v2 import (
    canonical_checkpoint_record_bytes_v2,
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
)
from mg_chain_checkpoint_provider_v2 import advance_checkpoint_v2
from mg_chain_checkpoint_authenticated_adapter_v2 import (
    V2AuthenticatedCheckpointProviderAdapter,
)
from mg_chain_checkpoint_sqlite_backend_v2 import V2SQLiteSignedCheckpointBackend


class V2SQLiteSignedCheckpointBackendTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tempdir.name, "checkpoints.sqlite3")
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.signer = SigningKey.from_secret_exponent(71, curve=NIST256p)
        self.backend = self.make_backend()
        self.adapter = self.make_adapter()
        self.bootstrap = {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "height": 0,
            "block_hash": None,
            "sequence": 0,
            "previous_record_hash": None,
        }

    def tearDown(self):
        self.tempdir.cleanup()

    def make_backend(self):
        return V2SQLiteSignedCheckpointBackend(
            self.path, self.signer, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def make_adapter(self):
        public_der = self.signer.get_verifying_key().to_der()
        import hashlib
        key_id = hashlib.sha256(public_der).hexdigest()
        return V2AuthenticatedCheckpointProviderAdapter(
            self.backend, {key_id: public_der},
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def next_record(self, previous):
        return {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "height": previous["height"] + 1,
            "block_hash": "b" * 64,
            "sequence": previous["sequence"] + 1,
            "previous_record_hash": checkpoint_record_hash_v2(
                previous, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        }

    def advance(self, record):
        return advance_checkpoint_v2(
            self.adapter, record, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_bootstrap_and_successor_are_signed_and_readable(self):
        self.advance(self.bootstrap)
        successor = self.next_record(self.bootstrap)
        self.advance(successor)
        current = parse_checkpoint_record_json_v2(
            self.adapter.read_current_authenticated(),
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        self.assertEqual(current, successor)
        history = self.adapter.read_history_authenticated()
        self.assertEqual(len(history), 2)
        self.assertTrue(self.backend.verify_local_history()["valid"])
        self.assertFalse(self.backend.verify_local_history()["rollback_resistant"])

    def test_history_survives_backend_reopen(self):
        self.advance(self.bootstrap)
        self.backend = self.make_backend()
        self.adapter = self.make_adapter()
        self.assertEqual(len(self.adapter.read_history_authenticated()), 1)

    def test_update_and_delete_are_rejected_by_append_only_triggers(self):
        self.advance(self.bootstrap)
        with contextlib.closing(sqlite3.connect(self.path)) as connection, connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE checkpoint_records SET record_hash = ? WHERE sequence = 0",
                    ("f" * 64,),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM checkpoint_records WHERE sequence = 0")
        self.assertEqual(len(self.adapter.read_history_authenticated()), 1)

    def test_duplicate_bootstrap_conflicts_without_overwrite(self):
        self.advance(self.bootstrap)
        with self.assertRaises(ValueError):
            self.advance(self.bootstrap)
        self.assertEqual(len(self.adapter.read_history_authenticated()), 1)

    def test_skipped_height_is_rejected(self):
        self.advance(self.bootstrap)
        skipped = dict(self.next_record(self.bootstrap), height=2)
        with self.assertRaisesRegex(ValueError, "exactly one next block height"):
            self.advance(skipped)
        self.assertEqual(len(self.adapter.read_history_authenticated()), 1)

    def test_concurrent_compare_and_append_has_one_winner(self):
        self.advance(self.bootstrap)
        candidate = self.next_record(self.bootstrap)
        expected_hash = checkpoint_record_hash_v2(
            self.bootstrap, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        candidate_bytes = canonical_checkpoint_record_bytes_v2(
            candidate, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        barrier = threading.Barrier(2)
        outcomes = []
        lock = threading.Lock()

        def writer():
            barrier.wait(timeout=5)
            result = self.backend.compare_and_append_signed(
                expected_sequence=0,
                expected_record_hash=expected_hash,
                next_record_bytes=candidate_bytes,
            )
            with lock:
                outcomes.append(result is not None)

        threads = [threading.Thread(target=writer) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(len(self.adapter.read_history_authenticated()), 2)

    def test_restoring_old_database_file_restores_old_valid_history(self):
        self.advance(self.bootstrap)
        snapshot = os.path.join(self.tempdir.name, "bootstrap-snapshot.sqlite3")
        shutil.copy2(self.path, snapshot)
        self.advance(self.next_record(self.bootstrap))

        # This is a deliberate rollback demonstration, not an accepted recovery path.
        shutil.copy2(snapshot, self.path)
        self.backend = self.make_backend()
        self.adapter = self.make_adapter()
        report = self.backend.verify_local_history()
        self.assertTrue(report["valid"])
        self.assertEqual(report["tip_height"], 0)
        self.assertFalse(report["rollback_resistant"])
        self.assertEqual(len(self.adapter.read_history_authenticated()), 1)

    def test_local_history_is_empty_before_bootstrap(self):
        self.assertEqual(
            self.backend.verify_local_history(),
            {
                "valid": True, "record_count": 0,
                "tip_sequence": None, "tip_height": None,
                "rollback_resistant": False,
            },
        )


if __name__ == "__main__":
    unittest.main()
