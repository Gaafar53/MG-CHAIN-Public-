"""Verify the local node identity survives separate OS process restarts."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
IDENTITY_SCRIPT = ROOT / "mg_peer_identity.py"


class PeerIdentityProcessPersistenceTests(unittest.TestCase):
    def test_peer_id_is_stable_across_independent_processes(self):
        with tempfile.TemporaryDirectory() as directory:
            key_file = Path(directory) / "node-identity.pem"

            def read_identity_from_fresh_process():
                result = subprocess.run(
                    [
                        sys.executable,
                        str(IDENTITY_SCRIPT),
                        "--key-file",
                        str(key_file),
                    ],
                    cwd=ROOT,
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                return json.loads(result.stdout)

            first = read_identity_from_fresh_process()
            self.assertTrue(key_file.is_file())
            self.assertFalse(first["private_key_exported"])
            self.assertRegex(first["peer_id"], r"^mgp1-[0-9a-f]{64}$")

            second = read_identity_from_fresh_process()

            self.assertEqual(first["peer_id"], second["peer_id"])
            self.assertEqual(first["public_key_der_base64"],
                             second["public_key_der_base64"])
            self.assertEqual(first["chain_id"], 7737005)
            self.assertEqual(second["network"], "MG-CHAIN")


if __name__ == "__main__":
    unittest.main()
