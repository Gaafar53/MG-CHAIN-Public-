import unittest

from mg_chain_swarm_analyzer import (
    SwarmAnalysisError,
    SwarmTrendAnalyzer,
)


class SwarmTrendAnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = SwarmTrendAnalyzer()

    def test_empty_history(self):
        result = self.analyzer.analyze([])
        self.assertEqual(result["samples"], 0)
        self.assertEqual(result["connection_trend"], "UNKNOWN")

    def test_rising_capacity_and_transitions(self):
        history = [
            {"connection_ratio": 0.20, "health": "NORMAL"},
            {"connection_ratio": 0.55, "health": "NORMAL"},
            {"connection_ratio": 0.82, "health": "CAPACITY_WARNING"},
            {"connection_ratio": 1.00, "health": "CAPACITY_REACHED"},
        ]
        result = self.analyzer.analyze(history)
        self.assertEqual(result["connection_trend"], "RISING")
        self.assertEqual(result["latest_health"], "CAPACITY_REACHED")
        self.assertEqual(result["warning_samples"], 1)
        self.assertEqual(result["capacity_reached_samples"], 1)
        self.assertEqual(result["health_transitions"], 2)
        self.assertEqual(result["peak_connection_ratio"], 1.0)

    def test_falling_trend(self):
        history = [
            {"connection_ratio": 0.90, "health": "CAPACITY_WARNING"},
            {"connection_ratio": 0.40, "health": "NORMAL"},
        ]
        self.assertEqual(
            self.analyzer.analyze(history)["connection_trend"],
            "FALLING",
        )

    def test_small_change_is_stable(self):
        history = [
            {"connection_ratio": 0.50, "health": "NORMAL"},
            {"connection_ratio": 0.54, "health": "NORMAL"},
        ]
        self.assertEqual(
            self.analyzer.analyze(history)["connection_trend"],
            "STABLE",
        )

    def test_rejects_invalid_ratio(self):
        for ratio in (-0.1, 1.1, float("nan"), True):
            with self.subTest(ratio=ratio):
                with self.assertRaises(SwarmAnalysisError):
                    self.analyzer.analyze([{
                        "connection_ratio": ratio,
                        "health": "NORMAL",
                    }])

    def test_rejects_unknown_health(self):
        with self.assertRaises(SwarmAnalysisError):
            self.analyzer.analyze([{
                "connection_ratio": 0.2,
                "health": "COMPROMISED",
            }])

    def test_rejects_oversized_history(self):
        history = [
            {"connection_ratio": 0.2, "health": "NORMAL"}
        ] * 1001
        with self.assertRaises(SwarmAnalysisError):
            self.analyzer.analyze(history)

    def test_rejects_non_sequence_input(self):
        with self.assertRaises(SwarmAnalysisError):
            self.analyzer.analyze(None)


    def test_rejects_extremely_large_integer_ratio(self):
        with self.assertRaises(SwarmAnalysisError):
            self.analyzer.analyze([{
                "connection_ratio": 10 ** 10000,
                "health": "NORMAL",
            }])

    def test_rejects_non_string_health_values(self):
        for health in (None, 1, [], {}, True):
            with self.subTest(health=health):
                with self.assertRaises(SwarmAnalysisError):
                    self.analyzer.analyze([{
                        "connection_ratio": 0.2,
                        "health": health,
                    }])

    def test_rejects_infinite_ratios(self):
        for ratio in (float("inf"), float("-inf")):
            with self.subTest(ratio=ratio):
                with self.assertRaises(SwarmAnalysisError):
                    self.analyzer.analyze([{
                        "connection_ratio": ratio,
                        "health": "NORMAL",
                    }])

    def test_rejects_missing_snapshot_fields(self):
        for snapshot in (
            {},
            {"connection_ratio": 0.2},
            {"health": "NORMAL"},
        ):
            with self.subTest(snapshot=snapshot):
                with self.assertRaises(SwarmAnalysisError):
                    self.analyzer.analyze([snapshot])

    def test_accepts_exact_snapshot_limit(self):
        history = [
            {"connection_ratio": 0.2, "health": "NORMAL"}
        ] * self.analyzer.MAX_SNAPSHOTS

        result = self.analyzer.analyze(history)
        self.assertEqual(result["samples"], self.analyzer.MAX_SNAPSHOTS)


if __name__ == "__main__":
    unittest.main()
