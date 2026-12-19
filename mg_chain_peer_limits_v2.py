"""Per-peer connection and message admission limits for MG-CHAIN v2."""
import time


class V2PeerAdmissionError(ValueError):
    """Invalid admission-controller configuration or peer identity."""


class V2PeerAdmissionController:
    """In-process bounded limiter for one peer runtime.

    The limiter is intentionally local to one runtime. Distributed abuse
    controls still require upstream firewalls, deployment quotas, and operator
    monitoring.
    """

    def __init__(self, *, max_connections_per_peer=2, messages_per_second=10,
                 burst=20, clock=None):
        if type(max_connections_per_peer) is not int or max_connections_per_peer < 1:
            raise V2PeerAdmissionError("max_connections_per_peer must be positive")
        if type(messages_per_second) not in (int, float) or messages_per_second <= 0:
            raise V2PeerAdmissionError("messages_per_second must be positive")
        if type(burst) is not int or burst < 1:
            raise V2PeerAdmissionError("burst must be positive")
        self.max_connections_per_peer = max_connections_per_peer
        self.messages_per_second = float(messages_per_second)
        self.burst = float(burst)
        self._clock = time.monotonic if clock is None else clock
        self._connections = {}
        self._buckets = {}

    def acquire_connection(self, peer_id):
        self._validate_peer_id(peer_id)
        current = self._connections.get(peer_id, 0)
        if current >= self.max_connections_per_peer:
            raise V2PeerAdmissionError("Peer connection quota exceeded")
        self._connections[peer_id] = current + 1

    def release_connection(self, peer_id):
        if not isinstance(peer_id, str):
            return
        current = self._connections.get(peer_id, 0)
        if current <= 1:
            self._connections.pop(peer_id, None)
        else:
            self._connections[peer_id] = current - 1

    def allow_message(self, peer_id, *, cost=1):
        self._validate_peer_id(peer_id)
        if type(cost) not in (int, float) or cost <= 0:
            raise V2PeerAdmissionError("Message cost must be positive")
        now = self._clock()
        tokens, updated = self._buckets.get(peer_id, (self.burst, now))
        tokens = min(self.burst, tokens + max(0.0, now - updated) * self.messages_per_second)
        if tokens < cost:
            raise V2PeerAdmissionError("Peer message rate limit exceeded")
        self._buckets[peer_id] = (tokens - float(cost), now)
        return True

    @staticmethod
    def _validate_peer_id(peer_id):
        if not isinstance(peer_id, str) or not peer_id.startswith("mgp1-"):
            raise V2PeerAdmissionError("Invalid peer identity")
