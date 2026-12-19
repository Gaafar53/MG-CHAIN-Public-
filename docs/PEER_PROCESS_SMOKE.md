"""Separate-process authenticated peer smoke test, loopback only."""
import asyncio
import base64
import multiprocessing
import os
import queue
import tempfile
import unittest
from pathlib import Path

from mg_chain_peer_protocol import ReplayGuard
from mg_chain_peer_runtime import PeerNodeRuntime, PeerRuntimeError, ping_peer
from mg_peer_identity import describe_identity, load_or_create_identity
from mg_chain_crypto import NIST256p, SigningKey


async def _serve_in_child(server_key_path, client_peer_id, client_public_der,
                          replay_db_path, ready_queue):
    server_key = load_or_create_identity(server_key_path)
    server_identity = describe_identity(server_key)
    runtime = PeerNodeRuntime(
        signing_key=server_key,
        trusted_peers={client_peer_id: client_public_der},
        replay_guard=ReplayGuard(replay_db_path),
        max_connections=2,
        handshake_timeout=5,
        idle_timeout=10,
    )
    host, port = await runtime.start("127.0.0.1", 0)
    ready_queue.put({
        "host": host,
        "port": port,
        "server_peer_id": server_identity["peer_id"],
        "pid": os.getpid(),
    })
    try:
        await asyncio.Event().wait()
    finally:
        await runtime.close()


def _server_process_entry(server_key_path, client_peer_id, client_public_der,
                          replay_db_path, ready_queue):
    try:
        asyncio.run(_serve_in_child(
            server_key_path, client_peer_id, client_public_der,
            replay_db_path, ready_queue,
        ))
    except BaseException as error:
        try:
            ready_queue.put({"error": type(error).__name__ + ": " + str(error)})
        except Exception:
            pass
        raise


class SeparateProcessPeerSmokeTests(unittest.IsolatedAsyncioTestCase):
    async def test_two_os_processes_authenticate_and_reject_untrusted_identity(self):
        with tempfile.TemporaryDirectory(prefix="mg-peer-process-") as tmp:
            root = Path(tmp)
            client_key = load_or_create_identity(root / "client.pem")
            server_key = load_or_create_identity(root / "server.pem")
            client_identity = describe_identity(client_key)
            server_identity = describe_identity(server_key)
            client_public_der = base64.b64decode(
                client_identity["public_key_der_base64"], validate=True
            )
            server_public_der = base64.b64decode(
                server_identity["public_key_der_base64"], validate=True
            )

            context = multiprocessing.get_context("spawn")
            ready = context.Queue()
            process = context.Process(
                target=_server_process_entry,
                args=(
                    str(root / "server.pem"),
                    client_identity["peer_id"],
                    client_public_der,
                    str(root / "server-replay.sqlite3"),
                    ready,
                ),
                name="mg-chain-peer-server",
            )
            process.start()
            try:
                try:
                    details = await asyncio.wait_for(
                        asyncio.to_thread(ready.get, True, 15), timeout=17
                    )
                except (queue.Empty, asyncio.TimeoutError) as error:
                    self.fail(
                        "Separate server process did not become ready; "
                        f"exitcode={process.exitcode}"
                    )
                self.assertNotIn("error", details, details)
                self.assertNotEqual(details["pid"], os.getpid())
                self.assertTrue(process.is_alive())

                trusted_server = {
                    server_identity["peer_id"]: server_public_der
                }
                result = await ping_peer(
                    details["host"], details["port"],
                    signing_key=client_key,
                    trusted_servers=trusted_server,
                    timeout=5,
                )
                self.assertTrue(result["authenticated"])
                self.assertEqual(result["server_peer_id"], server_identity["peer_id"])
                self.assertEqual(result["ping"], "PONG")
                self.assertEqual(result["transport"], "LOOPBACK_ONLY")

                stranger = SigningKey.generate(curve=NIST256p)
                with self.assertRaisesRegex(
                    PeerRuntimeError, "connection or authentication failed"
                ):
                    await ping_peer(
                        details["host"], details["port"],
                        signing_key=stranger,
                        trusted_servers=trusted_server,
                        timeout=5,
                    )
                self.assertTrue(process.is_alive())
            finally:
                if process.is_alive():
                    process.terminate()
                await asyncio.to_thread(process.join, 10)
                if process.is_alive():
                    process.kill()
                    await asyncio.to_thread(process.join, 5)
                ready.close()
                ready.join_thread()


if __name__ == "__main__":
    unittest.main()
