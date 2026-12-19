"""Concurrent replay attempts from independent OS processes."""
import multiprocessing
import tempfile
import unittest
from pathlib import Path

from mg_chain_peer_protocol import PeerProtocolError, ReplayGuard


PEER_ID = "mgp1-" + ("b" * 64)
OTHER_PEER_ID = "mgp1-" + ("d" * 64)
NONCE = "c7" * 32
WORKERS = 8


def _race_replay_nonce(database_path, worker_id, ready_queue, start_event, result_queue):
    guard = ReplayGuard(database_path)
    ready_queue.put(worker_id)
    if not start_event.wait(timeout=20):
        result_queue.put((worker_id, "ERROR", "start barrier timed out"))
        return

    try:
        guard.consume(PEER_ID, NONCE, now=2000)
        outcome = "ACCEPTED"
    except PeerProtocolError as error:
        if "Replayed" in str(error):
            outcome = "REPLAYED"
        else:
            outcome = "ERROR:" + str(error)
    except Exception as error:
        outcome = "ERROR:" + type(error).__name__ + ":" + str(error)

    result_queue.put((worker_id, outcome))


def _consume_scoped_nonce(database_path, peer_id, nonce, ready_queue,
                          start_event, result_queue):
    guard = ReplayGuard(database_path)
    ready_queue.put(peer_id)
    if not start_event.wait(timeout=20):
        result_queue.put((peer_id, "ERROR", "start barrier timed out"))
        return

    try:
        guard.consume(peer_id, nonce, now=3000)
        outcome = "ACCEPTED"
    except PeerProtocolError as error:
        if "Replayed" in str(error):
            outcome = "REPLAYED"
        else:
            outcome = "ERROR:" + str(error)
    except Exception as error:
        outcome = "ERROR:" + type(error).__name__ + ":" + str(error)

    result_queue.put((peer_id, outcome))


class ReplayGuardConcurrentProcessTests(unittest.TestCase):
    def test_only_one_process_can_consume_the_same_nonce(self):
        with tempfile.TemporaryDirectory(prefix="mg-replay-race-") as tmp:
            database_path = str(Path(tmp) / "replay.sqlite3")
            # Initialize the database before workers start, so this test focuses
            # on concurrent consume() transactions rather than schema creation.
            ReplayGuard(database_path)

            context = multiprocessing.get_context("spawn")
            ready = context.Queue()
            results = context.Queue()
            start = context.Event()
            processes = [
                context.Process(
                    target=_race_replay_nonce,
                    args=(database_path, index, ready, start, results),
                    name=f"mg-replay-racer-{index}",
                )
                for index in range(WORKERS)
            ]

            try:
                for process in processes:
                    process.start()

                ready_workers = {
                    ready.get(timeout=30) for _ in range(WORKERS)
                }
                self.assertEqual(ready_workers, set(range(WORKERS)))
                start.set()

                outcomes = [
                    results.get(timeout=30) for _ in range(WORKERS)
                ]
                for process in processes:
                    process.join(timeout=10)
                    self.assertFalse(process.is_alive())
                    self.assertEqual(process.exitcode, 0)

                statuses = [outcome for _, outcome in outcomes]
                self.assertEqual(statuses.count("ACCEPTED"), 1, outcomes)
                self.assertEqual(statuses.count("REPLAYED"), WORKERS - 1, outcomes)
                self.assertFalse(
                    any(status.startswith("ERROR") for status in statuses),
                    outcomes,
                )
            finally:
                start.set()
                for process in processes:
                    if process.is_alive():
                        process.terminate()
                        process.join(timeout=5)
                ready.close()
                results.close()
                ready.join_thread()
                results.join_thread()

    def test_same_nonce_is_accepted_concurrently_for_distinct_peers(self):
        with tempfile.TemporaryDirectory(prefix="mg-replay-peer-scope-") as tmp:
            database_path = str(Path(tmp) / "replay.sqlite3")
            # Initialize once so both spawned processes contend on the same DB.
            ReplayGuard(database_path)

            context = multiprocessing.get_context("spawn")
            ready = context.Queue()
            results = context.Queue()
            start = context.Event()
            peers = (PEER_ID, OTHER_PEER_ID)
            processes = [
                context.Process(
                    target=_consume_scoped_nonce,
                    args=(database_path, peer_id, NONCE, ready, start, results),
                    name=f"mg-replay-peer-{index}",
                )
                for index, peer_id in enumerate(peers)
            ]

            try:
                for process in processes:
                    process.start()

                ready_peers = {
                    ready.get(timeout=30) for _ in processes
                }
                self.assertEqual(ready_peers, set(peers))
                start.set()

                outcomes = [
                    results.get(timeout=30) for _ in processes
                ]
                for process in processes:
                    process.join(timeout=10)
                    self.assertFalse(process.is_alive())
                    self.assertEqual(process.exitcode, 0)

                self.assertEqual(
                    {peer_id: status for peer_id, status in outcomes},
                    {PEER_ID: "ACCEPTED", OTHER_PEER_ID: "ACCEPTED"},
                    outcomes,
                )
            finally:
                start.set()
                for process in processes:
                    if process.is_alive():
                        process.terminate()
                        process.join(timeout=5)
                ready.close()
                results.close()
                ready.join_thread()
                results.join_thread()


if __name__ == "__main__":
    unittest.main()
