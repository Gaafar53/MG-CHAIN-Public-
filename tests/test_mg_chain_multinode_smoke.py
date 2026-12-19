import tempfile
import unittest
from pathlib import Path

from mg_chain_multinode_smoke import run_four_validator_smoke


class MultiNodeSmokeTests(unittest.TestCase):
    def test_four_independent_processes_converge(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_four_validator_smoke(Path(directory))
        self.assertEqual(result["validators"], 4)
        self.assertTrue(result["converged"])
        self.assertTrue(result["block_hash"])
        self.assertTrue(result["state_root"])
        self.assertFalse(result["finalized"])


if __name__ == "__main__":
    unittest.main()
