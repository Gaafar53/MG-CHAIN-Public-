import unittest

from scripts.mg_chain_v3_local_cycle import run_local_cycle


class V3LocalCycleRunnerTests(unittest.TestCase):
    def test_full_local_cycle_initializes_executes_commits_and_reopens(self):
        result = run_local_cycle()
        self.assertTrue(result["test_only"])
        self.assertTrue(result["genesis_initialized"])
        self.assertTrue(result["transition_history_verified"])
        self.assertTrue(result["prevote_quorum_verified"])
        self.assertTrue(result["precommit_quorum_verified"])
        self.assertTrue(result["local_committed"])
        self.assertTrue(result["database_reopened"])
        self.assertEqual(result["height"], 1)
        self.assertEqual(result["balances_base_units"]["mg3-test-alice"], "875")
        self.assertEqual(result["balances_base_units"]["mg3-test-bob"], "125")
        self.assertFalse(result["finalized"])
        self.assertFalse(result["public_network"])
        self.assertFalse(result["rollback_resistant"])
        self.assertTrue(result["temporary_data_discarded_on_exit"])


if __name__ == "__main__":
    unittest.main()
