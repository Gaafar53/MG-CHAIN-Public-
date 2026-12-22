"""Read-only local monitoring agent for MG-SWARM AI v0.1."""

import time


class SwarmAgentError(ValueError):
    pass


class MGSwarmAgent:
    def __init__(self, runtime, memory, *, warning_ratio=0.75):
        if not callable(getattr(memory, "record", None)):
            raise SwarmAgentError("memory must provide record()")

        if (
            type(warning_ratio) not in (int, float)
            or not 0.1 <= warning_ratio <= 1.0
        ):
            raise SwarmAgentError("invalid warning_ratio")

        if type(getattr(runtime, "max_connections", None)) is not int:
            raise SwarmAgentError("invalid max_connections")

        if not hasattr(runtime, "active_connections"):
            raise SwarmAgentError("missing active_connections")

        if not hasattr(runtime, "address"):
            raise SwarmAgentError("missing runtime address")

        self.runtime = runtime
        self.memory = memory
        self.warning_ratio = float(warning_ratio)

    def inspect(self):
        active = self.runtime.active_connections
        maximum = self.runtime.max_connections

        if type(active) is not int or active < 0:
            raise SwarmAgentError("invalid active connection count")

        if maximum < 1 or active > maximum:
            raise SwarmAgentError("inconsistent connection metrics")

        ratio = active / maximum

        if active == maximum:
            health = "CAPACITY_REACHED"
            recommendations = [{
                "code": "CONNECTION_CAPACITY_REACHED",
                "severity": "warning",
                "reason": "Active connections reached the configured maximum.",
                "action": "Review connection demand and node capacity manually.",
            }]
        elif ratio >= self.warning_ratio:
            health = "CAPACITY_WARNING"
            recommendations = [{
                "code": "CONNECTION_CAPACITY_WARNING",
                "severity": "notice",
                "reason": "Active connections are near the configured maximum.",
                "action": "Monitor connection usage and investigate unusual demand.",
            }]
        else:
            health = "NORMAL"
            recommendations = []

        snapshot = {
            "agent": "MG-SWARM",
            "version": "0.1",
            "observed_at": time.time(),
            "runtime": "MG-CHAIN",
            "health": health,
            "active_connections": active,
            "max_connections": maximum,
            "connection_ratio": round(ratio, 4),
            "listening": self.runtime.address is not None,
            "recommendations": recommendations,
        }

        self.memory.record("NODE_INSPECTION", {
            "health": health,
            "active_connections": active,
            "max_connections": maximum,
            "recommendation_codes": [
                item["code"] for item in recommendations
            ],
        })

        return snapshot
