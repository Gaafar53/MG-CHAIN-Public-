import copy
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_peer_discovery_v2 import (
    V2PeerDiscoveryError, create_bootstrap_record, verify_bootstrap_record,
)


class V2PeerDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.key = SigningKey.generate(curve=NIST256p)
        self.public = self.key.get_verifying_key().to_der()

    def record(self):
        return create_bootstrap_record(
            self.key, host="8.8.8.8", port=443, expires_at=200,
        )

    def test_signed_public_record_verifies(self):
        result = verify_bootstrap_record(self.record(), self.public, now=100)
        self.assertTrue(result["valid"])
        self.assertFalse(result["trusted"])
        self.assertEqual(result["port"], 443)

    def test_expired_record_is_rejected(self):
        with self.assertRaisesRegex(V2PeerDiscoveryError, "expired"):
            verify_bootstrap_record(self.record(), self.public, now=200)

    def test_tampered_endpoint_is_rejected(self):
        record = self.record()
        record["host"] = "1.1.1.1"
        with self.assertRaises(V2PeerDiscoveryError):
            verify_bootstrap_record(record, self.public, now=100)

    def test_private_and_loopback_endpoints_are_rejected(self):
        for host in ("127.0.0.1", "10.0.0.1", "192.168.1.2"):
            with self.subTest(host=host), self.assertRaises(V2PeerDiscoveryError):
                create_bootstrap_record(self.key, host=host, port=443, expires_at=200)

    def test_signature_key_mismatch_is_rejected(self):
        other = SigningKey.generate(curve=NIST256p)
        with self.assertRaises(V2PeerDiscoveryError):
            verify_bootstrap_record(self.record(), other.get_verifying_key().to_der(), now=100)

    def test_input_record_is_not_mutated(self):
        record = self.record()
        original = copy.deepcopy(record)
        verify_bootstrap_record(record, self.public, now=100)
        self.assertEqual(record, original)


if __name__ == "__main__":
    unittest.main()
