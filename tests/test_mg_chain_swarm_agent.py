import tempfile
import unittest
from types import SimpleNamespace

from mg_chain_swarm_memory import SwarmMemory, SwarmMemoryError
from mg_chain_swarm_agent import MGSwarmAgent, SwarmAgentError


class SwarmMemoryTests(unittest.TestCase):
    def test_record_and_read_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            memory = SwarmMemory(f"{tmp}/memory.db")
            memory.record("TEST_EVENT", {"value": 10})

            events = memory.recent()

            self.assertEqual(memory.count(), 1)
            self.assertEqual(events[0]["event_type"], "TEST_EVENT")
            self.assertEqual(events[0]["payload"]["value"], 10)

    def test_memory_is_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            memory = SwarmMemory(f"{tmp}/memory.db", max_events=3)

            for value in range(5):
                memory.record("TEST", {"value": value})

            events = memory.recent(3)

            self.assertEqual(memory.count(), 3)
            self.assertEqual(
                [item["payload"]["value"] for item in events],
                [4, 3, 2],
            )

    def test_rejects_invalid_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            memory = SwarmMemory(f"{tmp}/memory.db")

            with self.assertRaises(SwarmMemoryError):
                memory.record("TEST", {"value": float("nan")})


class SwarmAgentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.memory = SwarmMemory(f"{self.tmp.name}/memory.db")

    def make_runtime(self, active=1, maximum=8, address=("127.0.0.1", 7737)):
        return SimpleNamespace(
            active_connections=active,
            max_connections=maximum,
            address=address,
        )

    def test_normal_health(self):
        agent = MGSwarmAgent(self.make_runtime(), self.memory)

        result = agent.inspect()

        self.assertEqual(result["health"], "NORMAL")
        self.assertEqual(result["connection_ratio"], 0.125)
        self.assertEqual(self.memory.count(), 1)

    def test_capacity_warning(self):
        agent = MGSwarmAgent(
            self.make_runtime(active=6),
            self.memory,
        )

        result = agent.inspect()

        self.assertEqual(result["health"], "CAPACITY_WARNING")
        self.assertEqual(
            result["recommendations"][0]["code"],
            "CONNECTION_CAPACITY_WARNING",
        )

    def test_capacity_reached(self):
        agent = MGSwarmAgent(
            self.make_runtime(active=8),
            self.memory,
        )

        result = agent.inspect()

        self.assertEqual(result["health"], "CAPACITY_REACHED")

    def test_disconnected_runtime(self):
        agent = MGSwarmAgent(
            self.make_runtime(address=None),
            self.memory,
        )

        result = agent.inspect()

        self.assertFalse(result["listening"])

    def test_rejects_negative_connections(self):
        agent = MGSwarmAgent(
            self.make_runtime(active=-1),
            self.memory,
        )

        with self.assertRaises(SwarmAgentError):
            agent.inspect()

    def test_rejects_over_capacity(self):
        agent = MGSwarmAgent(
            self.make_runtime(active=9),
            self.memory,
        )

        with self.assertRaises(SwarmAgentError):
            agent.inspect()

    def test_rejects_invalid_warning_ratio(self):
        with self.assertRaises(SwarmAgentError):
            MGSwarmAgent(
                self.make_runtime(),
                self.memory,
                warning_ratio=0,
            )

    def test_agent_does_not_mutate_runtime(self):
        runtime = self.make_runtime(active=2)
        before = vars(runtime).copy()

        MGSwarmAgent(runtime, self.memory).inspect()

        self.assertEqual(vars(runtime), before)


if __name__ == "__main__":
    unittest.main()
