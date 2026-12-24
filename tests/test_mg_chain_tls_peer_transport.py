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
    ping_tls_peer,
    request_tls_block_batch,
    fetch_and_validate_tls_block_batch,
    start_tls_peer_server,
)
from mg_chain_tls_transport import create_client_context, create_server_context
from mg_chain_peer_protocol import ReplayGuard
from mg_chain_peer_runtime import PeerNodeRuntime
from mg_chain_crypto import NIST256p, SigningKey


class _EchoRuntime:
    async def _handle_connection(self, reader, writer):
        try:
            data = await reader.readexactly(1)
            writer.write(data + b"!")
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


class _QuietRuntime:
    async def _handle_connection(self, reader, writer):
        try:
            await reader.read(1)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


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
                try:
                    writer.write(b"M")
                    await writer.drain()
                    self.assertEqual(await reader.readexactly(2), b"M!")
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(exercise())

    def test_client_adapter_rejects_revoked_server_certificate(self):
        async def exercise():
            server = await start_tls_peer_server(
                _QuietRuntime(), ssl_context=self.server_context,
                trusted_client_fingerprints=self.pins,
            )
            try:
                port = server.sockets[0].getsockname()[1]
                with self.assertRaises(TLSPeerTransportError):
                    await open_tls_peer_connection(
                        "127.0.0.1", port, ssl_context=self.client_context,
                        server_hostname="localhost",
                        trusted_server_fingerprints=self.pins,
                        revoked_server_fingerprints=set(self.pins),
                    )
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(exercise())

    def test_adapter_rejects_invalid_host_types_and_names(self):
        async def exercise():
            for host in (None, "", "localhost", "example.com", "0.0.0.0", "::"):
                with self.subTest(host=host):
                    with self.assertRaises(TLSPeerTransportError):
                        await start_tls_peer_server(
                            _EchoRuntime(), ssl_context=self.server_context,
                            trusted_client_fingerprints=self.pins,
                            host=host,
                        )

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


    def test_tls_transport_binds_certificate_to_signed_peer_identity(self):
        client_cert = Path(self.tmp.name) / "client.pem"
        client_key = Path(self.tmp.name) / "client.key"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(client_key), "-out", str(client_cert),
                "-sha256", "-days", "2", "-nodes",
                "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost",
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        client_der_value = ssl.PEM_cert_to_DER_cert(client_cert.read_text())
        client_der = (
            bytes.fromhex(client_der_value)
            if isinstance(client_der_value, str) else client_der_value
        )

        server_key = SigningKey.generate(curve=NIST256p)
        client_signing_key = SigningKey.generate(curve=NIST256p)

        def peer_id(key):
            return "mgp1-" + hashlib.sha256(
                key.get_verifying_key().to_der()
            ).hexdigest()

        server_id = peer_id(server_key)
        client_id = peer_id(client_signing_key)
        server_der_value = ssl.PEM_cert_to_DER_cert(self.cert.read_text())
        server_der = (
            bytes.fromhex(server_der_value)
            if isinstance(server_der_value, str) else server_der_value
        )
        server_pins = {
            hashlib.sha256(server_der).hexdigest(): server_id
        }
        client_pins = {
            hashlib.sha256(client_der).hexdigest(): client_id
        }
        server_context = create_server_context(
            certfile=str(self.cert), keyfile=str(self.key),
            client_ca_file=str(client_cert),
        )
        client_context = create_client_context(
            certfile=str(client_cert), keyfile=str(client_key),
            server_ca_file=str(self.cert),
        )

        sync_entries = [
            {"block": {"height": 7}, "votes": [], "round": 0}
        ]

        async def exercise():
            runtime = PeerNodeRuntime(
                signing_key=server_key,
                trusted_peers={client_id: client_signing_key.get_verifying_key().to_der()},
                replay_guard=ReplayGuard(str(Path(self.tmp.name) / "replay.sqlite")),
                version_negotiation={"active_version": 2, "supported_versions": [1, 2]},
                sync_provider=lambda start, limit: sync_entries[
                    max(0, start - 7):max(0, start - 7) + limit
                ],
            )
            server = await start_tls_peer_server(
                runtime, ssl_context=server_context,
                trusted_client_fingerprints=client_pins,
            )
            try:
                port = server.sockets[0].getsockname()[1]
                result = await ping_tls_peer(
                    "127.0.0.1", port,
                    signing_key=client_signing_key,
                    trusted_servers={server_id: server_key.get_verifying_key().to_der()},
                    ssl_context=client_context,
                    server_hostname="localhost",
                    trusted_server_fingerprints=server_pins,
                    version_negotiation={"active_version": 2, "supported_versions": [1, 2]},
                )
                self.assertTrue(result["authenticated"])
                self.assertEqual(result["server_peer_id"], server_id)
                self.assertEqual(result["ping"], "PONG")

                sync_result = await request_tls_block_batch(
                    "127.0.0.1", port,
                    signing_key=client_signing_key,
                    trusted_servers={server_id: server_key.get_verifying_key().to_der()},
                    ssl_context=client_context,
                    server_hostname="localhost",
                    trusted_server_fingerprints=server_pins,
                    from_height=7,
                    max_blocks=2,
                    version_negotiation={"active_version": 2, "supported_versions": [1, 2]},
                )
                self.assertTrue(sync_result["authenticated"])
                self.assertEqual(sync_result["transport"], "TLS1.3_LOOPBACK_ONLY")
                self.assertEqual(sync_result["entries"][0]["block"]["height"], 7)
                self.assertFalse(sync_result["validated"])
                self.assertFalse(sync_result["committed"])
                self.assertFalse(sync_result["finalized"])

                from mg_chain_block import _block_hash_fields
                from mg_chain_certificate import sign_vote, validator_id
                validator_keys = [
                    SigningKey.generate(curve=NIST256p) for _ in range(4)
                ]
                validator_public_keys = {
                    validator_id(key.get_verifying_key().to_der()):
                        key.get_verifying_key().to_der()
                    for key in validator_keys
                }
                proposer_id = next(iter(validator_public_keys))
                parent_hash = "a" * 64
                block = {
                    "network": "MG-CHAIN",
                    "chain_id": 7737005,
                    "height": 7,
                    "parent_hash": parent_hash,
                    "proposer_id": proposer_id,
                    "transactions": [],
                }
                block["block_hash"] = _block_hash_fields(block)
                votes = [
                    sign_vote(
                        key, height=7, round_number=0,
                        block_hash=block["block_hash"],
                        parent_hash=parent_hash,
                    )
                    for key in validator_keys[:3]
                ]
                sync_entries[:] = [
                    {"block": block, "votes": votes, "round": 0}
                ]
                validated = await fetch_and_validate_tls_block_batch(
                    "127.0.0.1", port,
                    signing_key=client_signing_key,
                    trusted_servers={server_id: server_key.get_verifying_key().to_der()},
                    ssl_context=client_context,
                    server_hostname="localhost",
                    trusted_server_fingerprints=server_pins,
                    validator_public_keys=validator_public_keys,
                    parent_state={
                        "accounts": {
                            "mg1-alice": {"balance": 1000, "nonce": 0},
                            "mg1-bob": {"balance": 250, "nonce": 0},
                        },
                        "total_supply": 1250,
                    },
                    start_height=7,
                    start_parent_hash=parent_hash,
                    max_blocks=1,
                    version_negotiation={"active_version": 2, "supported_versions": [1, 2]},
                )
                self.assertTrue(validated["validated"])
                self.assertEqual(validated["validation"]["blocks_verified"], 1)
                self.assertFalse(validated["persisted"])
                self.assertFalse(validated["committed"])
                self.assertFalse(validated["finalized"])

                wrong_server_pins = {
                    hashlib.sha256(server_der).hexdigest(): "mgp1-" + ("c" * 64)
                }
                with self.assertRaises(TLSPeerTransportError):
                    await ping_tls_peer(
                        "127.0.0.1", port,
                        signing_key=client_signing_key,
                        trusted_servers={server_id: server_key.get_verifying_key().to_der()},
                        ssl_context=client_context,
                        server_hostname="localhost",
                        trusted_server_fingerprints=wrong_server_pins,
                    )
            finally:
                server.close()
                await server.wait_closed()

            wrong_client_pins = {
                hashlib.sha256(client_der).hexdigest(): "mgp1-" + ("d" * 64)
            }
            rejecting_server = await start_tls_peer_server(
                runtime, ssl_context=server_context,
                trusted_client_fingerprints=wrong_client_pins,
            )
            try:
                rejecting_port = rejecting_server.sockets[0].getsockname()[1]
                with self.assertRaises(TLSPeerTransportError):
                    await ping_tls_peer(
                        "127.0.0.1", rejecting_port,
                        signing_key=client_signing_key,
                        trusted_servers={server_id: server_key.get_verifying_key().to_der()},
                        ssl_context=client_context,
                        server_hostname="localhost",
                        trusted_server_fingerprints=server_pins,
                    )
            finally:
                rejecting_server.close()
                await rejecting_server.wait_closed()

        asyncio.run(exercise())



if __name__ == "__main__":
    unittest.main()
