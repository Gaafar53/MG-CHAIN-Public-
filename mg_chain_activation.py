"""Fail-closed activation gate for MG-CHAIN public environments.

This module does not open sockets or launch validators. It provides one explicit
preflight contract so an operational wrapper cannot accidentally expose the
current loopback/experimental runtime as a public network.
"""
from dataclasses import dataclass


REQUIRED_GATES = (
    "genesis_frozen",
    "numeric_v2_migrated",
    "transaction_authentication_reviewed",
    "secure_transport_reviewed",
    "peer_discovery_reviewed",
    "independent_validators_tested",
    "canonical_finality_reviewed",
    "rollback_recovery_tested",
    "security_review_complete",
)


class ActivationBlockedError(RuntimeError):
    """Raised whenever one or more public-activation gates are not closed."""


@dataclass(frozen=True)
class ActivationReport:
    environment: str
    ready: bool
    passed: tuple
    blockers: tuple

    def as_dict(self):
        return {
            "environment": self.environment,
            "ready": self.ready,
            "passed": list(self.passed),
            "blockers": list(self.blockers),
            "public_network": self.ready,
        }


def check_activation(gates, *, environment="public-testnet"):
    """Evaluate an explicit gate map; missing or false gates always block."""
    if environment not in {"public-testnet", "mainnet"}:
        raise ActivationBlockedError("Unsupported activation environment")
    if not isinstance(gates, dict):
        raise ActivationBlockedError("Activation gates must be an object")

    passed = tuple(name for name in REQUIRED_GATES if gates.get(name) is True)
    blockers = tuple(name for name in REQUIRED_GATES if gates.get(name) is not True)
    if environment == "mainnet" and gates.get("external_audit_complete") is not True:
        blockers += ("external_audit_complete",)
    return ActivationReport(
        environment=environment,
        ready=not blockers,
        passed=passed,
        blockers=blockers,
    )


def require_activation(gates, *, environment="public-testnet"):
    """Return a ready report or fail closed before any public runtime starts."""
    report = check_activation(gates, environment=environment)
    if not report.ready:
        raise ActivationBlockedError(
            "Public activation blocked: " + ", ".join(report.blockers)
        )
    return report


if __name__ == "__main__":
    report = check_activation({}, environment="public-testnet")
    print(report.as_dict())
