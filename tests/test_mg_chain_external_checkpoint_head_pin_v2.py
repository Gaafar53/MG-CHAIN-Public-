import hashlib
import shutil
import tempfile
import unittest

from mg_chain_checkpoint_authenticated_adapter_v2 import V2AuthenticatedCheckpointProviderAdapter
from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError, advance_checkpoint_v2
from mg_chain_checkpoint_record_v2 import checkpoint_record_hash_v2
from mg_chain_checkpoint_sqlite_backend_v2 import V2SQLiteSignedCheckpointBackend
from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_external_checkpoint_head_pin_v2 import verify_checkpoint_history_against_external_head_pin_v2


class ExternalCheckpointHeadPinTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db_path = self.temp.name + "/provider.sqlite3"
        self.snapshot_path = self.temp.name + "/provider-bootstrap.sqlite3"
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.signer = SigningKey.from_secret_exponent(731, curve=NIST256p)
        self.public_der = self.signer.get_verifying_key().to_der()
        self.key_id = hashlib.sha256(self.public_der).hexdigest()
        self.backend = self._backend()
        self.adapter = self._adapter(self.backend)
        self.bootstrap = {
            "schema_version": 1, "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash, "height": 0,
            "block_hash": None, "sequence": 0,
            "previous_record_hash": None,
        }
        self.successor = {
            "schema_version": 1, "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash, "height": 1,
            "block_hash": "b" * 64, "sequence": 1,
            "previous_record_hash": checkpoint_record_hash_v2(
                self.bootstrap, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        }
        advance_checkpoint_v2(
            self.adapter, self.bootstrap,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def _backend(self):
        return V2SQLiteSignedCheckpointBackend(
            self.db_path, self.signer,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def _adapter(self, backend):
        return V2AuthenticatedCheckpointProviderAdapter(
            backend, {self.key_id: self.public_der},
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def _advance(self):
        advance_checkpoint_v2(
            self.adapter, self.successor,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        return {
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "sequence": 1,
            "record_hash": checkpoint_record_hash_v2(
                self.successor, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        }

    def _verify(self, pin, adapter=None):
        return verify_checkpoint_history_against_external_head_pin_v2(
            self.adapter if adapter is None else adapter,
            pin, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_matches_complete_authenticated_history_and_independent_pin(self):
        pin = self._advance()
        result = self._verify(pin)
        self.assertTrue(result["external_head_pin_matched"])
        self.assertTrue(result["history_complete_from_bootstrap"])
        self.assertEqual(result["history_record_count"], 2)
        self.assertEqual(result["height"], 1)
        self.assertFalse(result["pin_provenance_independently_authenticated"])
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])

    def test_restored_old_sqlite_snapshot_is_rejected_by_newer_external_pin(self):
        shutil.copy2(self.db_path, self.snapshot_path)
        pin = self._advance()
        shutil.copy2(self.snapshot_path, self.db_path)
        restored = self._adapter(self._backend())
        with self.assertRaisesRegex(
            V2CheckpointProviderError,
            "history length does not match the external head pin",
        ):
            self._verify(pin, restored)

    def test_wrong_pinned_record_hash_is_rejected(self):
        pin = self._advance()
        pin["record_hash"] = "c" * 64
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "does not match the independent external head pin"
        ):
            self._verify(pin)

    def test_wrong_sequence_is_rejected(self):
        pin = self._advance()
        pin["sequence"] = 0
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "history length does not match"
        ):
            self._verify(pin)

    def test_wrong_chain_id_and_genesis_are_rejected(self):
        pin = self._advance()
        with self.assertRaisesRegex(V2CheckpointProviderError, "chain ID mismatch"):
            self._verify(dict(pin, chain_id=self.chain_id + 1))
        with self.assertRaisesRegex(V2CheckpointProviderError, "genesis mismatch"):
            self._verify(dict(pin, genesis_hash="d" * 64))

    def test_malformed_and_boolean_sequence_pins_are_rejected(self):
        pin = self._advance()
        with self.assertRaisesRegex(V2CheckpointProviderError, "invalid schema"):
            self._verify(dict(pin, unexpected=True))
        with self.assertRaisesRegex(V2CheckpointProviderError, "sequence is invalid"):
            self._verify(dict(pin, sequence=True))

    def test_provider_outage_fails_closed(self):
        pin = self._advance()
        class OfflineAdapter:
            def read_history_authenticated(self):
                raise OSError("offline")
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "Could not verify authenticated checkpoint history"
        ):
            self._verify(pin, OfflineAdapter())


if __name__ == "__main__":
    unittest.main()
