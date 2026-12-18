import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey

from mg_chain_block import _block_hash_fields
from mg_chain_certificate import sign_vote, validator_id
from mg_chain_peer_protocol import ReplayGuard
from mg_chain_peer_runtime import PeerNodeRuntime
from mg_chain_sync_service import (
    PeerSyncServiceError, fetch_and_validate_peer_batch,
    fetch_validate_and_journal_peer_batch,
)
from mg_chain_peer_sync_store import PeerSyncJournal


class PeerSyncServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        self.validators = {
            validator_id(key.get_verifying_key().to_der()):
                key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.proposer = next(iter(self.validators))
        self.parent = "a" * 64
        self.state = {
            "accounts": {
                "mg1-alice": {"balance": 1000, "nonce": 0},
                "mg1-bob": {"balance": 250, "nonce": 0},
            },
            "total_supply": 1250,
        }
        self.block = {
            "network": "MG-CHAIN", "chain_id": 7737005, "height": 1,
            "parent_hash": self.parent, "proposer_id": self.proposer,
            "transactions": [],
        }
        self.block["block_hash"] = _block_hash_fields(self.block)
        self.votes = [
            sign_vote(key, height=1, round_number=0,
                      block_hash=self.block["block_hash"],
                      parent_hash=self.parent)
            for key in self.keys[:3]
        ]
        self.entries = [{"block": self.block, "votes": self.votes, "round": 0}]
        self.client = SigningKey.generate(curve=NIST256p)
        self.client_id, self.client_der = self.details(self.client)
        self.server = self.keys[0]
        self.server_id, self.server_der = self.details(self.server)
        trusted = {
            self.client_id: self.client_der,
            self.server_id: self.server_der,
        }
        self.runtime = PeerNodeRuntime(
            signing_key=self.server, trusted_peers=trusted,
            replay_guard=ReplayGuard(str(Path(self.temp.name) / "replay.sqlite")),
            sync_provider=lambda start, limit: self.entries[:limit],
        )
        self.host, self.port = await self.runtime.start()

    async def asyncTearDown(self):
        await self.runtime.close()
        self.temp.cleanup()

    @staticmethod
    def details(key):
        import hashlib
        der = key.get_verifying_key().to_der()
        return "mgp1-" + hashlib.sha256(der).hexdigest(), der

    async def test_fetches_authenticated_peer_and_validates_batch_locally(self):
        result = await fetch_and_validate_peer_batch(
            self.host, self.port, signing_key=self.client,
            trusted_servers={self.server_id: self.server_der},
            validator_public_keys=self.validators, parent_state=self.state,
            start_height=1, start_parent_hash=self.parent,
        )
        self.assertTrue(result["transport_authenticated"])
        self.assertTrue(result["batch_valid"])
        self.assertEqual(result["blocks_verified"], 1)
        self.assertFalse(result["persisted"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["canonical_chain_changed"])


    async def test_fetch_validate_journal_and_reverify_after_reopen(self):
        journal_path = str(Path(self.temp.name) / "peer-sync.sqlite")
        result = await fetch_validate_and_journal_peer_batch(
            self.host, self.port, signing_key=self.client,
            trusted_servers={self.server_id: self.server_der},
            validator_public_keys=self.validators, parent_state=self.state,
            start_height=1, start_parent_hash=self.parent,
            journal_path=journal_path,
        )
        self.assertTrue(result["persisted"])
        self.assertTrue(result["persisted_as_candidates"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])
        reopened = PeerSyncJournal(journal_path)
        recovered = reopened.reverify_batch(
            result["journal_batch_id"], self.validators, self.state,
            expected_parent_hash=self.parent,
        )
        self.assertTrue(recovered["valid"])
        self.assertTrue(recovered["reverified_after_restart"])
        self.assertFalse(recovered["committed"])
        self.assertFalse(recovered["finalized"])

    async def test_invalid_peer_batch_is_not_journaled(self):
        self.entries = [{"block": self.block, "votes": self.votes[:2], "round": 0}]
        journal_path = str(Path(self.temp.name) / "invalid-peer-sync.sqlite")
        with self.assertRaises(PeerSyncServiceError):
            await fetch_validate_and_journal_peer_batch(
                self.host, self.port, signing_key=self.client,
                trusted_servers={self.server_id: self.server_der},
                validator_public_keys=self.validators, parent_state=self.state,
                start_height=1, start_parent_hash=self.parent,
                journal_path=journal_path,
            )
        journal = PeerSyncJournal(journal_path)
        self.assertEqual(journal.list_batches(), [])

    async def test_rejects_peer_batch_with_insufficient_quorum(self):
        self.entries = [{
            "block": self.block, "votes": self.votes[:2], "round": 0,
        }]
        with self.assertRaises(PeerSyncServiceError):
            await fetch_and_validate_peer_batch(
                self.host, self.port, signing_key=self.client,
                trusted_servers={self.server_id: self.server_der},
                validator_public_keys=self.validators, parent_state=self.state,
                start_height=1, start_parent_hash=self.parent,
            )


if __name__ == "__main__":
    unittest.main()
