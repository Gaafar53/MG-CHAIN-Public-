import unittest

from mg_chain_activation import (
    ActivationBlockedError, REQUIRED_GATES, check_activation, require_activation,
)


class ActivationGateTests(unittest.TestCase):
    def test_missing_gates_block_public_testnet(self):
        report = check_activation({})
        self.assertFalse(report.ready)
        self.assertFalse(report.as_dict()["public_network"])
        self.assertIn("secure_transport_reviewed", report.blockers)

    def test_all_testnet_gates_allow_preflight(self):
        gates = {name: True for name in REQUIRED_GATES}
        report = require_activation(gates, environment="public-testnet")
        self.assertTrue(report.ready)
        self.assertEqual(report.blockers, ())

    def test_transaction_authentication_is_required_for_public_testnet(self):
        gates = {name: True for name in REQUIRED_GATES}
        gates["transaction_authentication_reviewed"] = False
        report = check_activation(gates, environment="public-testnet")
        self.assertFalse(report.ready)
        self.assertIn("transaction_authentication_reviewed", report.blockers)

    def test_mainnet_requires_external_audit(self):
        gates = {name: True for name in REQUIRED_GATES}
        report = check_activation(gates, environment="mainnet")
        self.assertFalse(report.ready)
        self.assertEqual(report.blockers, ("external_audit_complete",))

    def test_blocked_activation_raises(self):
        with self.assertRaisesRegex(ActivationBlockedError, "Public activation blocked"):
            require_activation({"genesis_frozen": True})

    def test_unknown_environment_is_rejected(self):
        with self.assertRaises(ActivationBlockedError):
            check_activation({}, environment="development")


if __name__ == "__main__":
    unittest.main()
