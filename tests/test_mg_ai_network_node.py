import tempfile
import unittest
from pathlib import Path

from mg_ai_network import LocalAINode


class LocalAINodeTests(unittest.TestCase):
    def test_runs_supplied_local_model_and_records_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            node = LocalAINode(
                Path(tmp) / "node.db",
                lambda prompt: "local:" + prompt,
                node_id="phone-a",
            )
            self.assertEqual(node.ask("hello"), "local:hello")
            events = node.recent_events()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["event_type"], "LOCAL_INFERENCE")
            self.assertEqual(events[0]["payload"]["prompt"], "hello")

    def test_memory_is_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            node = LocalAINode(
                Path(tmp) / "node.db",
                lambda prompt: "ok",
                node_id="phone-a",
                max_events=2,
            )
            for prompt in ("one", "two", "three"):
                node.ask(prompt)
            events = node.recent_events()
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0]["payload"]["prompt"], "three")

    def test_rejects_event_limit_above_capacity(self):
        with tempfile.TemporaryDirectory() as tmp:
            node = LocalAINode(
                Path(tmp) / "node.db",
                lambda prompt: "ok",
                node_id="phone-a",
                max_events=2,
            )
            with self.assertRaises(ValueError):
                node.recent_events(3)

    def test_rejects_invalid_model_and_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(TypeError):
                LocalAINode(Path(tmp) / "node.db", None, node_id="phone-a")
            node = LocalAINode(
                Path(tmp) / "valid.db", lambda prompt: "ok", node_id="phone-a"
            )
            with self.assertRaises(ValueError):
                node.ask("")

    def test_does_not_accept_oversized_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            node = LocalAINode(
                Path(tmp) / "node.db",
                lambda prompt: "ok",
                node_id="phone-a",
                max_prompt_chars=3,
            )
            with self.assertRaises(ValueError):
                node.ask("long")


if __name__ == "__main__":
    unittest.main()
