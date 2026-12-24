import copy
import unittest

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_signed_transaction_v4 import (
    build_signed_transfer_v4,
    derive_address_v4,
)
from mg_chain_state_v4 import (
    V4StateError,
    apply_transfer_v4,
    execute_transactions_v4,
    state_root_v4,
    validate_state_v4,
)


class V4StateTests(unittest.TestCase):
    def setUp(self):
        self.alice_key = SigningKey.from_secret_exponent(41, curve=NIST256p)
        self.bob_key = SigningKey.from_secret_exponent(43, curve=NIST256p)
        self.carol_key = SigningKey.from_secret_exponent(47, curve=NIST256p)
        self.alice = derive_address_v4(self.alice_key.get_verifying_key().to_der())
        self.bob = derive_address_v4(self.bob_key.get_verifying_key().to_der())
        self.carol = derive_address_v4(self.carol_key.get_verifying_key().to_der())
        self.state = {
            "network": "MG-CHAIN", "chain_id": 7737005,
            "protocol_version": 4, "total_supply": "1000",
            "accounts": {
                self.alice: {"balance": "800", "nonce": "0"},
                self.bob: {"balance": "200", "nonce": "0"},
            },
        }

    def tx(self, amount="125", nonce="1", recipient=None):
        return build_signed_transfer_v4(
            self.alice_key, recipient=recipient or self.bob,
            amount=amount, nonce=nonce,
        )

    def test_signed_transfer_updates_balances_nonce_and_state_root(self):
        result = execute_transactions_v4(self.state, [self.tx()])
        updated = result["state"]
        self.assertEqual(updated["accounts"][self.alice]["balance"], "675")
        self.assertEqual(updated["accounts"][self.alice]["nonce"], "1")
        self.assertEqual(updated["accounts"][self.bob]["balance"], "325")
        self.assertEqual(updated["total_supply"], "1000")
        self.assertEqual(result["state_root"], state_root_v4(updated))
        self.assertTrue(result["supply_conserved"])
        self.assertFalse(result["committed"])
        self.assertFalse(result["finalized"])

    def test_recipient_creation_preserves_supply(self):
        result = apply_transfer_v4(
            self.state, self.tx(amount="25", recipient=self.carol)
        )
        self.assertEqual(result["state"]["accounts"][self.carol]["balance"], "25")
        self.assertEqual(result["state"]["accounts"][self.alice]["balance"], "775")
        self.assertEqual(result["state"]["total_supply"], "1000")

    def test_self_transfer_only_advances_nonce(self):
        result = apply_transfer_v4(
            self.state, self.tx(amount="50", recipient=self.alice)
        )["state"]
        self.assertEqual(result["accounts"][self.alice]["balance"], "800")
        self.assertEqual(result["accounts"][self.alice]["nonce"], "1")

    def test_unsigned_or_tampered_transfer_is_rejected(self):
        unsigned = self.tx()
        unsigned.pop("signature")
        with self.assertRaises(V4StateError):
            apply_transfer_v4(self.state, unsigned)
        tampered = self.tx()
        tampered["payload"]["amount"] = "126"
        with self.assertRaises(V4StateError):
            apply_transfer_v4(self.state, tampered)

    def test_unknown_sender_wrong_nonce_and_insufficient_balance_rejected(self):
        unknown_key = SigningKey.from_secret_exponent(53, curve=NIST256p)
        unknown_tx = build_signed_transfer_v4(
            unknown_key, recipient=self.bob, amount="1", nonce="1")
        with self.assertRaisesRegex(V4StateError, "does not exist"):
            apply_transfer_v4(self.state, unknown_tx)
        with self.assertRaisesRegex(V4StateError, "nonce"):
            apply_transfer_v4(self.state, self.tx(nonce="2"))
        with self.assertRaisesRegex(V4StateError, "Insufficient"):
            apply_transfer_v4(self.state, self.tx(amount="801"))

    def test_late_failure_returns_no_partial_state(self):
        good = self.tx(amount="10", nonce="1")
        bad = self.tx(amount="10", nonce="3")
        original = copy.deepcopy(self.state)
        with self.assertRaisesRegex(V4StateError, "Transaction 1"):
            execute_transactions_v4(self.state, [good, bad])
        self.assertEqual(self.state, original)

    def test_duplicate_transaction_intent_is_rejected(self):
        first = self.tx()
        second = self.tx()
        with self.assertRaisesRegex(V4StateError, "Duplicate"):
            execute_transactions_v4(self.state, [first, second])

    def test_invalid_supply_and_wrong_protocol_are_rejected(self):
        bad_supply = copy.deepcopy(self.state)
        bad_supply["total_supply"] = "999"
        with self.assertRaises(V4StateError):
            validate_state_v4(bad_supply)
        wrong_protocol = copy.deepcopy(self.state)
        wrong_protocol["protocol_version"] = 3
        with self.assertRaisesRegex(V4StateError, "mismatch"):
            validate_state_v4(wrong_protocol)


if __name__ == "__main__":
    unittest.main()
