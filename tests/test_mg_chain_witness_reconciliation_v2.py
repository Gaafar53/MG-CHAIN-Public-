import unittest

from mg_chain_witness_reconciliation_v2 import (
    V2WitnessReconciliationError,
    plan_witness_reconciliation_v2,
)


IDS = [f"witness-{i}" for i in range(4)]
TARGET = {
    "chain_id": 7737005,
    "genesis_hash": "a" * 64,
    "sequence": 8,
    "record_hash": "b" * 64,
    "previous_record_hash": "c" * 64,
}


def observation(witness_id, sequence=7, record_hash="c" * 64,
                available=True, pending_write=False):
    return {
        "witness_id": witness_id,
        "available": available,
        "sequence": sequence if available else None,
        "record_hash": record_hash if available else None,
        "pending_write": pending_write,
    }


class WitnessReconciliationPlannerTests(unittest.TestCase):
    def plan(self, observations, target=None):
        return plan_witness_reconciliation_v2(
            TARGET if target is None else target, observations, IDS
        )

    def test_three_confirmed_one_unavailable_needs_no_writes(self):
        observations = [
            observation("witness-0", 8, "b" * 64),
            observation("witness-1", 8, "b" * 64),
            observation("witness-2", 8, "b" * 64),
            observation("witness-3", available=False),
        ]
        result = self.plan(observations)
        self.assertTrue(result["quorum_reachable_after_planned_appends"])
        self.assertEqual(result["confirmed_witness_ids"], IDS[:3])
        self.assertEqual(result["append_plan_witness_ids"], [])
        self.assertFalse(result["writes_performed"])
        self.assertFalse(result["finalized"])

    def test_two_confirmed_one_appendable_reaches_quorum(self):
        observations = [
            observation("witness-0", 8, "b" * 64),
            observation("witness-1", 8, "b" * 64),
            observation("witness-2"),
            observation("witness-3", available=False),
        ]
        result = self.plan(observations)
        self.assertTrue(result["quorum_reachable_after_planned_appends"])
        self.assertEqual(result["append_plan_witness_ids"], ["witness-2"])

    def test_insufficient_possible_quorum_produces_no_append_plan(self):
        observations = [
            observation("witness-0", 8, "b" * 64),
            observation("witness-1"),
            observation("witness-2", available=False),
            observation("witness-3", available=False),
        ]
        result = self.plan(observations)
        self.assertFalse(result["quorum_reachable_after_planned_appends"])
        self.assertEqual(result["append_plan_witness_ids"], [])

    def test_ambiguous_write_requires_requery(self):
        observations = [
            observation("witness-0", 8, "b" * 64),
            observation("witness-1", 8, "b" * 64),
            observation("witness-2", pending_write=True),
            observation("witness-3", available=False),
        ]
        result = self.plan(observations)
        self.assertEqual(result["requery_required_witness_ids"], ["witness-2"])
        self.assertEqual(result["append_plan_witness_ids"], [])
        self.assertFalse(result["quorum_reachable_after_planned_appends"])

    def test_does_not_plan_rollback_for_ahead_witness(self):
        observations = [
            observation("witness-0", 8, "b" * 64),
            observation("witness-1", 8, "b" * 64),
            observation("witness-2", 9, "d" * 64),
            observation("witness-3", available=False),
        ]
        result = self.plan(observations)
        self.assertEqual(result["divergent_witness_ids"], ["witness-2"])
        self.assertEqual(result["append_plan_witness_ids"], [])
        self.assertFalse(result["rollback_performed"])

    def test_wrong_previous_hash_is_divergent(self):
        observations = [
            observation("witness-0", 8, "b" * 64),
            observation("witness-1", 8, "b" * 64),
            observation("witness-2", 7, "e" * 64),
            observation("witness-3", available=False),
        ]
        result = self.plan(observations)
        self.assertEqual(result["divergent_witness_ids"], ["witness-2"])
        self.assertEqual(result["append_plan_witness_ids"], [])

    def test_multi_step_gap_requires_catch_up_data(self):
        observations = [
            observation("witness-0", 8, "b" * 64),
            observation("witness-1", 8, "b" * 64),
            observation("witness-2", 5, "e" * 64),
            observation("witness-3", available=False),
        ]
        result = self.plan(observations)
        self.assertEqual(result["catch_up_required_witness_ids"], ["witness-2"])
        self.assertEqual(result["append_plan_witness_ids"], [])

    def test_duplicate_observation_is_rejected(self):
        observations = [
            observation("witness-0"),
            observation("witness-0"),
            observation("witness-2"),
            observation("witness-3"),
        ]
        with self.assertRaisesRegex(V2WitnessReconciliationError, "Duplicate"):
            self.plan(observations)

    def test_missing_observation_is_rejected(self):
        with self.assertRaisesRegex(V2WitnessReconciliationError, "Exactly four"):
            self.plan([observation(item) for item in IDS[:3]])

    def test_malformed_target_is_rejected(self):
        target = dict(TARGET)
        target["sequence"] = True
        with self.assertRaisesRegex(V2WitnessReconciliationError, "sequence"):
            self.plan([observation(item) for item in IDS], target)

    def test_unknown_witness_is_rejected(self):
        observations = [observation(item) for item in IDS]
        observations[0]["witness_id"] = "untrusted"
        with self.assertRaisesRegex(V2WitnessReconciliationError, "untrusted"):
            self.plan(observations)


if __name__ == "__main__":
    unittest.main()
