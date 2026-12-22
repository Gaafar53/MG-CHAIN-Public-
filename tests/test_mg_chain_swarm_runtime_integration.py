import tempfile
import unittest
from pathlib import Path

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_peer_protocol import ReplayGuard
from mg_chain_peer_runtime import PeerNodeRuntime, ping_peer

from mg_chain_swarm_memory import SwarmMemory
from mg_chain_swarm_agent import MGSwarmAgent


class SwarmRuntimeIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_agent_inspects_real_authenticated_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = SigningKey.generate(curve=NIST256p)
            server = SigningKey.generate(curve=NIST256p)

            import hashlib

            def details(key):
                der = key.get_verifying_key().to_der()
                peer_id = "mgp1-" + hashlib.sha256(der).hexdigest()
                return peer_id, der

            client_id, client_der = details(client)
            server_id, server_der = details(server)

            runtime = PeerNodeRuntime(
                signing_key=server,
                trusted_peers={client_id: client_der},
                replay_guard=ReplayGuard(
                    str(Path(tmp) / "replay.sqlite")
                ),
                max_connections=2,
            )

            memory = SwarmMemory(Path(tmp) / "swarm.sqlite")
            host, port = await runtime.start()

            try:
                result = await ping_peer(
                    host,
                    port,
                    signing_key=client,
                    trusted_servers={server_id: server_der},
                )

                self.assertTrue(result["authenticated"])
                self.assertEqual(result["ping"], "PONG")

                agent = MGSwarmAgent(runtime, memory)
                snapshot = agent.inspect()

                self.assertEqual(snapshot["agent"], "MG-SWARM")
                self.assertEqual(snapshot["runtime"], "MG-CHAIN")
                self.assertEqual(snapshot["health"], "NORMAL")
                self.assertTrue(snapshot["listening"])
                self.assertEqual(snapshot["max_connections"], 2)
                self.assertEqual(memory.count(), 1)
                self.assertEqual(
                    memory.recent()[0]["event_type"],
                    "NODE_INSPECTION",
                )
            finally:
                await runtime.close()


if __name__ == "__main__":
    unittest.main()
