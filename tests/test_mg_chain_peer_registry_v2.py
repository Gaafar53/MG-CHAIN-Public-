import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_peer_discovery_v2 import create_bootstrap_record
from mg_chain_peer_registry_v2 import V2PeerRegistry, V2PeerRegistryError


class V2PeerRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.registry = V2PeerRegistry(str(Path(self.temp.name) / "peers.sqlite"))
        self.key = SigningKey.generate(curve=NIST256p)
        self.public = self.key.get_verifying_key().to_der()
        self.record = create_bootstrap_record(
            self.key, host="8.8.8.8", port=443, expires_at=200,
        )
        self.peer_id = self.record["peer_id"]

    def tearDown(self):
        self.temp.cleanup()

    def test_record_is_stored_unapproved_then_manually_approved(self):
        result = self.registry.add_signed_record(self.record, self.public, now=100)
        self.assertFalse(result["approved"])
        self.assertEqual(self.registry.list_approved(now=100), [])
        self.registry.approve_peer(self.peer_id)
        reopened = V2PeerRegistry(self.registry.path)
        approved = reopened.list_approved(now=100)
        self.assertEqual(len(approved), 1)
        self.assertEqual(approved[0]["peer_id"], self.peer_id)

    def test_expired_peers_are_not_listed_and_can_be_purged(self):
        self.registry.add_signed_record(self.record, self.public, now=100)
        self.registry.approve_peer(self.peer_id)
        self.assertEqual(self.registry.list_approved(now=200), [])
        self.assertEqual(self.registry.purge_expired(now=200)["deleted"], 1)

    def test_unknown_peer_cannot_be_approved(self):
        with self.assertRaisesRegex(V2PeerRegistryError, "does not exist"):
            self.registry.approve_peer("mgp1-" + "f" * 64)

    def test_revoked_peer_is_removed_and_requires_reapproval(self):
        self.registry.add_signed_record(self.record, self.public, now=100)
        self.registry.approve_peer(self.peer_id)
        self.assertEqual(self.registry.revoke_peer(self.peer_id)["revoked"], True)
        self.assertEqual(self.registry.list_approved(now=100), [])
        with self.assertRaisesRegex(V2PeerRegistryError, "does not exist"):
            self.registry.approve_peer(self.peer_id)
        self.registry.unrevoke_peer(self.peer_id)
        self.registry.approve_peer(self.peer_id)
        self.assertEqual(len(self.registry.list_approved(now=100)), 1)


if __name__ == "__main__":
    unittest.main()
