import asyncio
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

    def test_revoked_certificate_is_rejected_even_when_pinned(self):
        with self.assertRaisesRegex(PeerTLSConfigError, "revoked"):
            verify_peer_certificate(
                self.der, {self.fingerprint: self.peer_id}, {self.fingerprint}
            )

    def test_certificate_rotation_allows_overlap_then_revokes_old_pin(self):
        next_cert = self.root / "next-identity.pem"
        next_key = self.root / "next-identity.key"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(next_key), "-out", str(next_cert),
                "-sha256", "-days", "2", "-nodes",
                "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost",
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        next_der_value = ssl.PEM_cert_to_DER_cert(next_cert.read_text())
        next_der = (
            bytes.fromhex(next_der_value)
            if isinstance(next_der_value, str) else next_der_value
        )
        next_fingerprint = hashlib.sha256(next_der).hexdigest()

        overlap = {
            self.fingerprint: self.peer_id,
            next_fingerprint: self.peer_id,
        }
        self.assertEqual(
            verify_peer_certificate(next_der, overlap), self.peer_id
        )
        self.assertEqual(
            verify_peer_certificate(self.der, overlap), self.peer_id
        )

        new_only = {next_fingerprint: self.peer_id}
        with self.assertRaisesRegex(PeerTLSConfigError, "revoked"):
            verify_peer_certificate(
                self.der, new_only, {self.fingerprint}
            )
        self.assertEqual(
            verify_peer_certificate(
                next_der, new_only, {self.fingerprint}
            ),
            self.peer_id,
        )

    def test_malformed_revocation_set_is_rejected(self):
        with self.assertRaises(PeerTLSConfigError):
            verify_peer_certificate(
                self.der, {self.fingerprint: self.peer_id}, {"not-a-fingerprint"}
            )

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


    def test_mutual_tls13_handshake_on_loopback(self):
        server_context = create_server_context(
            certfile=str(self.cert), keyfile=str(self.key),
            client_ca_file=str(self.cert),
        )
        client_context = create_client_context(
            certfile=str(self.cert), keyfile=str(self.key),
            server_ca_file=str(self.cert),
        )
        server_pin = {self.fingerprint: self.peer_id}
        observed = {}

        async def exercise():
            async def handle_client(reader, writer):
                try:
                    ssl_object = writer.get_extra_info("ssl_object")
                    client_der = ssl_object.getpeercert(binary_form=True)
                    observed["client_peer"] = verify_peer_certificate(
                        client_der, server_pin
                    )
                    payload = await reader.readexactly(4)
                    writer.write(payload)
                    await writer.drain()
                finally:
                    writer.close()
                    await writer.wait_closed()

            server = await asyncio.start_server(
                handle_client, host="127.0.0.1", port=0, ssl=server_context
            )
            try:
                port = server.sockets[0].getsockname()[1]
                reader, writer = await asyncio.open_connection(
                    host="127.0.0.1", port=port, ssl=client_context,
                    server_hostname="localhost",
                )
                try:
                    ssl_object = writer.get_extra_info("ssl_object")
                    server_der = ssl_object.getpeercert(binary_form=True)
                    observed["server_peer"] = verify_peer_certificate(
                        server_der, server_pin
                    )
                    writer.write(b"MGOK")
                    await writer.drain()
                    self.assertEqual(await reader.readexactly(4), b"MGOK")
                finally:
                    writer.close()
                    await writer.wait_closed()
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(exercise())
        self.assertEqual(observed["client_peer"], self.peer_id)
        self.assertEqual(observed["server_peer"], self.peer_id)


if __name__ == "__main__":
    unittest.main()
