import asyncio
import hashlib
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path

from mg_chain_tls_peer_transport import (
    TLSPeerTransportError,
    open_tls_peer_connection,
    start_tls_peer_server,
)
from mg_chain_tls_transport import create_client_context, create_server_context


class _EchoRuntime:
    async def _handle_connection(self, reader, writer):
        data = await reader.readexactly(1)
        writer.write(data + b"!")
        await writer.drain()


class TLSPeerAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.cert = root / "identity.pem"
        self.key = root / "identity.key"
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
        der = ssl.PEM_cert_to_DER_cert(self.cert.read_text())
        self.der = bytes.fromhex(der) if isinstance(der, str) else der
        self.peer_id = "mgp1-" + ("b" * 64)
        self.pins = {hashlib.sha256(self.der).hexdigest(): self.peer_id}
        self.server_context = create_server_context(
            certfile=str(self.cert), keyfile=str(self.key),
            client_ca_file=str(self.cert),
        )
        self.client_context = create_client_context(
            certfile=str(self.cert), keyfile=str(self.key),
            server_ca_file=str(self.cert),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_loopback_tls_adapter_exchanges_data_after_pinning(self):
        async def exercise():
            server = await start_tls_peer_server(
                _EchoRuntime(), ssl_context=self.server_context,
                trusted_client_fingerprints=self.pins,
            )
            try:
                port = server.sockets[0].getsockname()[1]
                reader, writer = await open_tls_peer_connection(
                    "127.0.0.1", port, ssl_context=self.client_context,
                    server_hostname="localhost",
                    trusted_server_fingerprints=self.pins,
                )
                writer.write(b"M")
                await writer.drain()
                self.assertEqual(await reader.readexactly(2), b"M!")
                writer.close()
                await writer.wait_closed()
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(exercise())

    def test_adapter_rejects_non_loopback_bind(self):
        async def exercise():
            with self.assertRaises(TLSPeerTransportError):
                await start_tls_peer_server(
                    _EchoRuntime(), ssl_context=self.server_context,
                    trusted_client_fingerprints=self.pins,
                    host="0.0.0.0",
                )

        asyncio.run(exercise())


if __name__ == "__main__":
    unittest.main()
