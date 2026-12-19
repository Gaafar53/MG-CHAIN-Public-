import json
import os
import tempfile
import threading
import unittest
from urllib.request import urlopen
from urllib.error import HTTPError

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mg_chain_witness_http_v2 import create_loopback_server
from mg_chain_witness_journal_v2 import SQLiteWitnessJournalV2

CHAIN_ID = 7737005
GENESIS = "a" * 64


class LoopbackWitnessHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.journal = SQLiteWitnessJournalV2(
            os.path.join(self.temp.name, "witness.sqlite3"),
            witness_id="local-witness",
            private_key=Ed25519PrivateKey.generate(),
            expected_chain_id=CHAIN_ID,
            expected_genesis_hash=GENESIS,
        )
        self.server = create_loopback_server(self.journal)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def _stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_server_binds_only_to_ipv4_loopback(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_health_is_explicitly_non_final(self):
        with urlopen(self.base + "/health", timeout=2) as response:
            payload = json.loads(response.read())
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["network_access"], "loopback-only")
        self.assertFalse(payload["finalized"])

    def test_head_is_not_found_before_bootstrap(self):
        with self.assertRaises(HTTPError) as caught:
            urlopen(self.base + "/v2/witness/head", timeout=2)
        self.assertEqual(caught.exception.code, 404)

    def test_append_requires_exact_compare_and_append_request(self):
        request = {
            "pin": {
                "chain_id": CHAIN_ID,
                "genesis_hash": GENESIS,
                "sequence": 0,
                "record_hash": "b" * 64,
            },
            "expected_journal_sequence": None,
            "expected_entry_hash": None,
        }
        from urllib.request import Request
        response = urlopen(Request(
            self.base + "/v2/witness/append",
            data=json.dumps(request).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        ), timeout=2)
        with response:
            receipt = json.loads(response.read())
        self.assertEqual(receipt["witness_id"], "local-witness")
        self.assertFalse(receipt["rollback_resistant"])
        self.assertFalse(receipt["finalized"])

    def test_unknown_route_is_not_found(self):
        with self.assertRaises(HTTPError) as caught:
            urlopen(self.base + "/public", timeout=2)
        self.assertEqual(caught.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
