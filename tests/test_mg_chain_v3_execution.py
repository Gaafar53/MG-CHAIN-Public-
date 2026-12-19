import copy
import unittest

from mg_chain_genesis_v3 import build_genesis_manifest_v3, genesis_state_v3
from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import validator_id_v3
from mg_chain_numeric import UINT256_MAX
from mg_chain_v3_execution import (
    V3ExecutionError, apply_transfer_v3, build_transfer_v3,
    execute_transfers_v3, transaction_id_v3, validate_state_v3,
)


def state():
    keys = {}
    for i in range(1, 5):
        key = SigningKey.from_secret_exponent(i, curve=NIST256p)
        der = key.get_verifying_key().to_der()
        keys[validator_id_v3(der)] = der
    manifest = build_genesis_manifest_v3(
        total_supply="1000",
        allocations={"mg3-test-alice": "800", "mg3-test-bob": "200"},
        validator_public_keys=keys,
    )
    return genesis_state_v3(manifest)


class V3TransferExecutionTests(unittest.TestCase):
    def test_transfer_and_deterministic_ordered_execution(self):
        parent = state()
        tx = build_transfer_v3(sender="mg3-test-alice",
                               recipient="mg3-test-bob", amount="125", nonce="1")
        one = execute_transfers_v3(parent, [tx])
        two = execute_transfers_v3(parent, [tx])
        self.assertEqual(one["state"], two["state"])
        self.assertEqual(one["state_root"], two["state_root"])
        self.assertEqual(one["state"]["accounts"]["mg3-test-alice"]["balance"], "675")
        self.assertEqual(one["state"]["accounts"]["mg3-test-bob"]["balance"], "325")
        self.assertTrue(one["supply_conserved"])
        self.assertFalse(one["committed"])

    def test_recipient_creation_and_sequential_nonce(self):
        parent = state()
        first = build_transfer_v3(sender="mg3-test-alice",
                                  recipient="mg3-test-carol", amount="10", nonce="1")
        second = build_transfer_v3(sender="mg3-test-alice",
                                   recipient="mg3-test-carol", amount="20", nonce="2")
        result = execute_transfers_v3(parent, [first, second])
        self.assertEqual(result["state"]["accounts"]["mg3-test-carol"]["balance"], "30")
        self.assertEqual(result["state"]["accounts"]["mg3-test-carol"]["nonce"], "0")

    def test_self_transfer_only_advances_nonce(self):
        parent = state()
        tx = build_transfer_v3(sender="mg3-test-alice",
                               recipient="mg3-test-alice", amount="50", nonce="1")
        result = apply_transfer_v3(parent, tx)["state"]
        self.assertEqual(result["accounts"]["mg3-test-alice"]["balance"], "800")
        self.assertEqual(result["accounts"]["mg3-test-alice"]["nonce"], "1")

    def test_rejects_unknown_sender_zero_amount_bad_nonce_and_insufficient_balance(self):
        base = state()
        for tx in [
            {"network":"MG-CHAIN","chain_id":7737005,"protocol_version":3,
             "type":"transfer","payload":{"sender":"mg3-test-missing","recipient":"mg3-test-bob","amount":"1","nonce":"1"}},
            build_transfer_v3(sender="mg3-test-alice",recipient="mg3-test-bob",amount="0",nonce="1")
            if False else {"network":"MG-CHAIN","chain_id":7737005,"protocol_version":3,"type":"transfer","payload":{"sender":"mg3-test-alice","recipient":"mg3-test-bob","amount":"0","nonce":"1"}},
            {"network":"MG-CHAIN","chain_id":7737005,"protocol_version":3,"type":"transfer","payload":{"sender":"mg3-test-alice","recipient":"mg3-test-bob","amount":"1","nonce":"2"}},
            {"network":"MG-CHAIN","chain_id":7737005,"protocol_version":3,"type":"transfer","payload":{"sender":"mg3-test-alice","recipient":"mg3-test-bob","amount":"801","nonce":"1"}},
        ]:
            with self.assertRaises(V3ExecutionError):
                apply_transfer_v3(base, tx)

    def test_rejects_noncanonical_numbers_and_wrong_version(self):
        base = state()
        tx = build_transfer_v3(sender="mg3-test-alice",recipient="mg3-test-bob",amount="1",nonce="1")
        tx["payload"]["amount"] = "01"
        with self.assertRaises(V3ExecutionError):
            transaction_id_v3(tx)
        tx["payload"]["amount"] = "1"
        tx["protocol_version"] = 2
        with self.assertRaises(V3ExecutionError):
            transaction_id_v3(tx)

    def test_late_failure_returns_no_partial_accepted_state(self):
        parent = state()
        good = build_transfer_v3(sender="mg3-test-alice",recipient="mg3-test-bob",amount="10",nonce="1")
        bad = build_transfer_v3(sender="mg3-test-alice",recipient="mg3-test-bob",amount="10",nonce="3")
        with self.assertRaisesRegex(V3ExecutionError, "Transaction 1"):
            execute_transfers_v3(parent, [good, bad])
        self.assertEqual(parent["accounts"]["mg3-test-alice"]["balance"], "800")

    def test_rejects_duplicate_transactions_and_preserves_parent(self):
        parent = state()
        tx = build_transfer_v3(sender="mg3-test-alice",recipient="mg3-test-bob",amount="1",nonce="1")
        with self.assertRaisesRegex(V3ExecutionError, "Duplicate"):
            execute_transfers_v3(parent, [tx, tx])
        self.assertEqual(parent["accounts"]["mg3-test-alice"]["nonce"], "0")

    def test_uint256_overflow_and_supply_invariants(self):
        bad = state()
        bad["accounts"]["mg3-test-alice"]["balance"] = str(UINT256_MAX)
        with self.assertRaises(V3ExecutionError):
            validate_state_v3(bad)

    def test_v2_domain_is_not_reused(self):
        from mg_chain_v3_execution import TX_DOMAIN_V3
        self.assertEqual(TX_DOMAIN_V3, b"MG-CHAIN-TRANSACTION-v3\\x00")


if __name__ == "__main__":
    unittest.main()
