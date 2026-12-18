import hashlib
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path

from mg_chain_tls_transport import (
    PeerTLSConfigError,
    TLS_VERSION,
    create_client_context,
    create_server_context,
    verify_peer_certificate,
)


class PeerTLSTransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cert = self.root / "identity.pem"
        self.key = self.root / "identity.key"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(self.key), "-out", str(self.cert),
                "-sha256", "-days", "2", "-nodes",
                "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost",
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.der = ssl.PEM_cert_to_DER_cert(self.cert.read_text())
        if isinstance(self.der, str):
            self.der = bytes.fromhex(self.der)
        self.peer_id = "mgp1-" + ("a" * 64)
        self.fingerprint = hashlib.sha256(self.der).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def test_server_context_requires_tls13_and_client_certificate(self):
        context = create_server_context(
            certfile=str(self.cert), keyfile=str(self.key),
            client_ca_file=str(self.cert),
        )
        self.assertEqual(context.minimum_version, TLS_VERSION)
        self.assertEqual(context.maximum_version, TLS_VERSION)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.options & ssl.OP_NO_COMPRESSION)

    def test_client_context_requires_tls13_and_hostname_validation(self):
        context = create_client_context(
            certfile=str(self.cert), keyfile=str(self.key),
            server_ca_file=str(self.cert),
        )
        self.assertEqual(context.minimum_version, TLS_VERSION)
        self.assertEqual(context.maximum_version, TLS_VERSION)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertTrue(context.options & ssl.OP_NO_COMPRESSION)

    def test_certificate_must_match_out_of_band_peer_pin(self):
        self.assertEqual(
            verify_peer_certificate(
                self.der, {self.fingerprint: self.peer_id}),
            self.peer_id,
        )

    def test_unknown_certificate_is_rejected(self):
        with self.assertRaisesRegex(PeerTLSConfigError, "not trusted"):
            verify_peer_certificate(self.der, {"0" * 64: self.peer_id})

    def test_empty_or_malformed_allowlist_is_rejected(self):
        with self.assertRaises(PeerTLSConfigError):
            verify_peer_certificate(self.der, {})
        with self.assertRaises(PeerTLSConfigError):
            verify_peer_certificate(self.der, {"NOT-A-FINGERPRINT": self.peer_id})

    def test_missing_tls_material_is_rejected(self):
        with self.assertRaises(PeerTLSConfigError):
            create_server_context(certfile="", keyfile="key", client_ca_file="ca")
        with self.assertRaises(PeerTLSConfigError):
            create_client_context(certfile="cert", keyfile="key", server_ca_file="")


if __name__ == "__main__":
    unittest.main()
