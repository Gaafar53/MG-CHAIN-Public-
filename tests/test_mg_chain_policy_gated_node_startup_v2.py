import unittest

from mg_chain_policy_gated_node_startup_v2 import (
    V2PolicyGatedStartupError,
    start_policy_gated_local_peer,
)


class FakeRuntime:
    def __init__(self, events, fail=False):
        self.events = events
        self.fail = fail

    async def start(self, host, port):
        self.events.append(("bind", host, port))
        if self.fail:
            raise OSError("bind failed")
        return host, port


def valid_evidence():
    return {
        "policy_verified_before_recovery": True,
        "governance_approvals_verified": True,
        "recovery_gate_read_only": True,
        "policy_activated": False,
        "validator_set_activated": False,
        "finalized": False,
        "rollback_resistant": False,
        "checkpoint_recovery": {"ok": True, "trusted": True, "external_checkpoint_authenticated": True, "finalized": False},
        "policy_sequence": 3,
        "policy_record_hash": "a" * 64,
    }


class PolicyGatedNodeStartupTests(unittest.IsolatedAsyncioTestCase):
    async def test_verification_finishes_before_listener_binds(self):
        events = []
        def verify():
            events.append(("verify",))
            return valid_evidence()

        result = await start_policy_gated_local_peer(
            FakeRuntime(events), "127.0.0.1", 8765, verify
        )
        self.assertEqual(events, [("verify",), ("bind", "127.0.0.1", 8765)])
        self.assertTrue(result["started"])
        self.assertTrue(result["policy_verified_before_bind"])
        self.assertFalse(result["finalized"])
        self.assertFalse(result["public_network"])

    async def test_async_verifier_is_awaited_before_bind(self):
        events = []
        async def verify():
            events.append(("verify-start",))
            events.append(("verify-complete",))
            return valid_evidence()

        await start_policy_gated_local_peer(
            FakeRuntime(events), "127.0.0.1", 8765, verify
        )
        self.assertEqual(events[0], ("verify-start",))
        self.assertEqual(events[1], ("verify-complete",))
        self.assertEqual(events[2], ("bind", "127.0.0.1", 8765))

    async def test_missing_verifier_fails_before_bind(self):
        events = []
        with self.assertRaisesRegex(V2PolicyGatedStartupError, "verifier is required"):
            await start_policy_gated_local_peer(
                FakeRuntime(events), "127.0.0.1", 8765, None
            )
        self.assertEqual(events, [])

    async def test_failed_policy_recovery_prevents_listener_bind(self):
        events = []
        def verify():
            events.append(("verify",))
            raise ValueError("invalid policy history")

        with self.assertRaisesRegex(V2PolicyGatedStartupError, "listener was not started"):
            await start_policy_gated_local_peer(
                FakeRuntime(events), "127.0.0.1", 8765, verify
            )
        self.assertEqual(events, [("verify",)])

    async def test_incomplete_or_finalized_evidence_fails_closed(self):
        for field, value in (
            ("policy_verified_before_recovery", False),
            ("governance_approvals_verified", False),
            ("recovery_gate_read_only", False),
            ("validator_set_activated", True),
            ("finalized", True),
            ("rollback_resistant", True),
            ("checkpoint_recovery", None),
            ("checkpoint_recovery", {"ok": True, "trusted": False, "external_checkpoint_authenticated": True, "finalized": False}),
            ("checkpoint_recovery", {"ok": True, "trusted": True, "external_checkpoint_authenticated": False, "finalized": False}),
        ):
            events = []
            evidence = valid_evidence()
            evidence[field] = value
            with self.subTest(field=field):
                with self.assertRaises(V2PolicyGatedStartupError):
                    await start_policy_gated_local_peer(
                        FakeRuntime(events), "127.0.0.1", 8765,
                        lambda: evidence,
                    )
                self.assertEqual(events, [])

    async def test_bind_failure_is_reported_after_successful_verification(self):
        events = []
        with self.assertRaisesRegex(V2PolicyGatedStartupError, "could not bind"):
            await start_policy_gated_local_peer(
                FakeRuntime(events, fail=True), "127.0.0.1", 8765,
                valid_evidence,
            )
        self.assertEqual(events, [("bind", "127.0.0.1", 8765)])


if __name__ == "__main__":
    unittest.main()
