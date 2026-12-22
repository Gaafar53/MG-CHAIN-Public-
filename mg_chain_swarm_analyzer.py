"""Read-only trend analysis for MG-SWARM AI v0.2."""

import math


class SwarmAnalysisError(ValueError):
    """Raised when monitoring history is malformed."""


class SwarmTrendAnalyzer:
    """Summarize a bounded sequence of MG-SWARM inspection snapshots."""

    MAX_SNAPSHOTS = 1000
    VALID_HEALTH = {"NORMAL", "CAPACITY_WARNING", "CAPACITY_REACHED"}

    def analyze(self, snapshots):
        if not isinstance(snapshots, (list, tuple)):
            raise SwarmAnalysisError("snapshots must be a list or tuple")
        if len(snapshots) > self.MAX_SNAPSHOTS:
            raise SwarmAnalysisError("too many snapshots")
        if not snapshots:
            return {
                "version": "0.2",
                "samples": 0,
                "latest_health": None,
                "average_connection_ratio": 0.0,
                "peak_connection_ratio": 0.0,
                "warning_samples": 0,
                "capacity_reached_samples": 0,
                "health_transitions": 0,
                "connection_trend": "UNKNOWN",
            }

        ratios = []
        health_states = []
        for index, snapshot in enumerate(snapshots):
            if not isinstance(snapshot, dict):
                raise SwarmAnalysisError(
                    f"snapshot {index} must be a dictionary"
                )
            ratio = snapshot.get("connection_ratio")
            health = snapshot.get("health")
            try:
                valid_ratio = (
                    type(ratio) in (int, float)
                    and math.isfinite(ratio)
                    and 0.0 <= ratio <= 1.0
                )
            except (OverflowError, TypeError, ValueError):
                valid_ratio = False
            if not valid_ratio:
                raise SwarmAnalysisError(
                    f"snapshot {index} has an invalid connection_ratio"
                )
            if not isinstance(health, str) or health not in self.VALID_HEALTH:
                raise SwarmAnalysisError(
                    f"snapshot {index} has an invalid health state"
                )
            ratios.append(float(ratio))
            health_states.append(health)

        first = ratios[0]
        last = ratios[-1]
        if last - first > 0.05:
            trend = "RISING"
        elif first - last > 0.05:
            trend = "FALLING"
        else:
            trend = "STABLE"

        return {
            "version": "0.2",
            "samples": len(ratios),
            "latest_health": health_states[-1],
            "average_connection_ratio": round(
                sum(ratios) / len(ratios), 4
            ),
            "peak_connection_ratio": round(max(ratios), 4),
            "warning_samples": health_states.count("CAPACITY_WARNING"),
            "capacity_reached_samples": health_states.count(
                "CAPACITY_REACHED"
            ),
            "health_transitions": sum(
                previous != current
                for previous, current in zip(
                    health_states, health_states[1:]
                )
            ),
            "connection_trend": trend,
        }
