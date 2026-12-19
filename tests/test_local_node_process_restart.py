"""Exercise the local node process lifecycle across a graceful restart."""
import asyncio
import json
import queue
import threading
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mg_chain_peer_protocol import (
    PeerProtocolError, create_hello, create_auth, read_frame, write_frame,
)
from mg_peer_identity import load_or_create_identity


ROOT = Path(__file__).resolve().parents[1]
NODE_SCRIPT = ROOT / "run_local_node.py"


async def _authenticate_with_fixed_nonce(port, signing_key, nonce):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        hello = create_hello(signing_key, client_nonce=nonce)
        await write_frame(writer, hello)
        challenge = await asyncio.wait_for(read_frame(reader), timeout=5)
        auth = create_auth(signing_key, hello, challenge)
        await write_frame(writer, auth)
        return await asyncio.wait_for(read_frame(reader), timeout=5)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


class LocalNodeProcessRestartTests(unittest.TestCase):
    def _start_node(self, key_file, replay_db):
        process = subprocess.Popen(
            [
                sys.executable, str(NODE_SCRIPT),
                "--port", "0",
                "--key-file", str(key_file),
                "--replay-db", str(replay_db),
            ],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        lines = queue.Queue()
        def read_output():
            try:
                for line in process.stdout:
                    lines.put(line)
            finally:
                lines.put(None)

        reader_thread = threading.Thread(target=read_output, daemon=True)
        reader_thread.start()
        output = []
        port = None
        try:
            while port is None or not any(
                item.startswith("Peer ID: ") for item in output
            ):
                try:
                    line = lines.get(timeout=10)
                except queue.Empty:
                    raise AssertionError(
                        "Local node did not announce its loopback address; "
                        f"output={''.join(output)!r}, exit={process.poll()!r}"
                    )
                if line is None:
                    raise AssertionError(
                        f"Local node exited before startup: {''.join(output)!r}"
                    )
                output.append(line)
                if line.startswith("Address: 127.0.0.1:"):
                    port = int(line.rsplit(":", 1)[1].strip())
        except Exception:
            self._stop_node(process)
            raise
        return process, port, "".join(output)

    @staticmethod
    def _stop_node(process):
        if process.poll() is not None:
            process.communicate(timeout=5)
            return
        process.send_signal(signal.SIGINT)
        try:
            process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)
            raise AssertionError("Local node did not stop after SIGINT")

    def _check_node(self, port, key_file):
        result = subprocess.run(
            [
                sys.executable, str(NODE_SCRIPT),
                "--check", "--port", str(port),
                "--key-file", str(key_file),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return json.loads(result.stdout)

    def test_authenticated_node_restarts_with_same_identity_and_replay_db(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key_file = root / "identity.pem"
            replay_db = root / "replay.sqlite3"

            first_process = None
            second_process = None
            try:
                first_process, first_port, first_output = self._start_node(
                    key_file, replay_db)
                first = self._check_node(first_port, key_file)
                self.assertTrue(first["reachable"])
                self.assertTrue(first["authenticated"])
                self.assertEqual(first["runtime"], "LOOPBACK_EXPERIMENTAL")
                self.assertFalse(first["finalized"])
                self.assertFalse(first["public_network"])
                self.assertIn(first["peer_id"], first_output)
                self.assertTrue(key_file.is_file())
                self.assertTrue(replay_db.is_file())

                self._stop_node(first_process)
                first_process = None

                second_process, second_port, second_output = self._start_node(
                    key_file, replay_db)
                second = self._check_node(second_port, key_file)

                self.assertTrue(second["reachable"])
                self.assertTrue(second["authenticated"])
                self.assertEqual(first["peer_id"], second["peer_id"])
                self.assertIn(second["peer_id"], second_output)
                self.assertEqual(second["chain_id"], 7737005)
                self.assertFalse(second["finalized"])
                self.assertFalse(second["public_network"])
            finally:
                if first_process is not None:
                    self._stop_node(first_process)
                if second_process is not None:
                    self._stop_node(second_process)

    def test_replay_nonce_is_rejected_after_node_process_restart(self):
        with tempfile.TemporaryDirectory(
            prefix="mg-node-replay-restart-"
        ) as directory:
            root = Path(directory)
            key_file = root / "identity.pem"
            replay_db = root / "replay.sqlite3"
            signing_key = load_or_create_identity(key_file)
            fixed_nonce = "d4" * 32
            first_process = None
            second_process = None
            try:
                first_process, first_port, _ = self._start_node(
                    key_file, replay_db)
                first_ack = asyncio.run(_authenticate_with_fixed_nonce(
                    first_port, signing_key, fixed_nonce))
                self.assertEqual(first_ack.get("type"), "ACK")

                self._stop_node(first_process)
                first_process = None

                second_process, second_port, _ = self._start_node(
                    key_file, replay_db)
                # The runtime rejects the replay by closing the connection
                # without an ACK; read_frame reports the resulting EOF.
                with self.assertRaisesRegex(
                    PeerProtocolError, "Truncated peer stream frame"
                ):
                    asyncio.run(_authenticate_with_fixed_nonce(
                        second_port, signing_key, fixed_nonce))
            finally:
                if first_process is not None:
                    self._stop_node(first_process)
                if second_process is not None:
                    self._stop_node(second_process)


if __name__ == "__main__":
    unittest.main()
