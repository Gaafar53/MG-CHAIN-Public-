import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_peer_limits_v2 import V2PeerAdmissionController
from mg_chain_peer_protocol import ReplayGuard
from mg_chain_peer_runtime import PeerNodeRuntime, PeerRuntimeError, ping_peer


class V2PeerRuntimeLimitTests(unittest.IsolatedAsyncioTestCase):
    async def test_runtime_enforces_message_rate_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            server_key = SigningKey.generate(curve=NIST256p)
            client_key = SigningKey.generate(curve=NIST256p)
            server_id = "mgp1-" + __import__("hashlib").sha256(
                server_key.get_verifying_key().to_der()
            ).hexdigest()
            client_id = "mgp1-" + __import__("hashlib").sha256(
                client_key.get_verifying_key().to_der()
            ).hexdigest()
            peers = {
                server_id: server_key.get_verifying_key().to_der(),
                client_id: client_key.get_verifying_key().to_der(),
            }
            runtime = PeerNodeRuntime(
                signing_key=server_key, trusted_peers=peers,
                replay_guard=ReplayGuard(str(root / "replay.sqlite")),
                admission_controller=V2PeerAdmissionController(
                    messages_per_second=0.01, burst=1,
                ),
            )
            address = await runtime.start()
            try:
                first = await ping_peer(
                    address[0], address[1], signing_key=client_key,
                    trusted_servers=peers,
                )
                self.assertTrue(first["authenticated"])
                with self.assertRaises(PeerRuntimeError):
                    await ping_peer(
                        address[0], address[1], signing_key=client_key,
                        trusted_servers=peers,
                    )
            finally:
                await runtime.close()


if __name__ == "__main__":
    unittest.main()
