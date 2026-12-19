import unittest

from mg_chain_peer_limits_v2 import (
    V2PeerAdmissionController, V2PeerAdmissionError,
)


class V2PeerAdmissionTests(unittest.TestCase):
    def test_connection_quota_and_release(self):
        controller = V2PeerAdmissionController(max_connections_per_peer=1)
        peer = "mgp1-" + "a" * 64
        controller.acquire_connection(peer)
        with self.assertRaisesRegex(V2PeerAdmissionError, "connection quota"):
            controller.acquire_connection(peer)
        controller.release_connection(peer)
        controller.acquire_connection(peer)

    def test_message_burst_is_limited(self):
        now = [100.0]
        controller = V2PeerAdmissionController(
            messages_per_second=1, burst=2, clock=lambda: now[0],
        )
        peer = "mgp1-" + "b" * 64
        self.assertTrue(controller.allow_message(peer))
        self.assertTrue(controller.allow_message(peer))
        with self.assertRaisesRegex(V2PeerAdmissionError, "rate limit"):
            controller.allow_message(peer)
        now[0] = 101.0
        self.assertTrue(controller.allow_message(peer))

    def test_invalid_peer_and_cost_are_rejected(self):
        controller = V2PeerAdmissionController()
        with self.assertRaises(V2PeerAdmissionError):
            controller.allow_message("not-a-peer")
        with self.assertRaises(V2PeerAdmissionError):
            controller.allow_message("mgp1-" + "c" * 64, cost=0)


if __name__ == "__main__":
    unittest.main()
