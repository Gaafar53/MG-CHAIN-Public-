"""Replay-guard persistence across independent OS processes."""
import multiprocessing
import queue
import tempfile
import unittest
from pathlib import Path

from mg_chain_peer_protocol import PeerProtocolError, ReplayGuard


PEER_ID = "mgp1-" + ("a" * 64)
NONCE = "9f" * 32


def _consume_nonce_in_child(database_path, result_queue):
    try:
        guard = ReplayGuard(database_path)
        result_queue.put(guard.consume(PEER_ID, NONCE, now=1000))
    except BaseException as error:
        result_queue.put("ERROR:" + type(error).__name__ + ":" + str(error))
        raise


class ReplayGuardProcessPersistenceTests(unittest.TestCase):
    def test_consumed_nonce_survives_process_exit_and_guard_reopen(self):
        with tempfile.TemporaryDirectory(prefix="mg-replay-process-") as tmp:
            database_path = str(Path(tmp) / "replay.sqlite3")
            context = multiprocessing.get_context("spawn")
            results = context.Queue()
            process = context.Process(
                target=_consume_nonce_in_child,
                args=(database_path, results),
                name="mg-replay-guard-writer",
            )
            process.start()
            try:
                self.assertEqual(results.get(timeout=15), True)
                process.join(timeout=10)
                self.assertFalse(process.is_alive())
                self.assertEqual(process.exitcode, 0)
            finally:
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=5)
                results.close()
                results.join_thread()

            reopened = ReplayGuard(database_path)
            with self.assertRaisesRegex(PeerProtocolError, "Replayed"):
                reopened.consume(PEER_ID, NONCE, now=1001)

            # A distinct nonce remains usable after reopening the same database.
            self.assertTrue(reopened.consume(PEER_ID, "a1" * 32, now=1001))


if __name__ == "__main__":
    unittest.main()
