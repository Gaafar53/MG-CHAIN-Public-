"""Isolated version-negotiation envelope for the future V2 peer path.

This module does not alter the current V1 handshake or activate V2. The active
version is an operator-controlled local input; a remote peer cannot select it
by advertising a version or cause an implicit downgrade.
"""

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
VERSION_HELLO_TYPE = "VERSION_HELLO"
VERSION_HELLO_FIELDS = {
    "type", "network", "chain_id", "supported_versions", "active_version",
}


class VersionNegotiationError(ValueError):
    """Raised when an authenticated peer version envelope is unsafe."""


def _validate_version(value, field):
    if type(value) is not int or not 1 <= value <= 255:
        raise VersionNegotiationError(f"{field} must be an integer from 1 to 255")


def _validate_supported_versions(values):
    if (not isinstance(values, list) or not values
            or len(values) > 16 or len(set(values)) != len(values)):
        raise VersionNegotiationError("supported_versions must be a unique non-empty list")
    for value in values:
        _validate_version(value, "supported_versions entry")
    if values != sorted(values):
        raise VersionNegotiationError("supported_versions must be sorted")


def create_version_hello(*, active_version, supported_versions):
    """Create a version envelope from trusted local configuration."""
    _validate_version(active_version, "active_version")
    _validate_supported_versions(supported_versions)
    if active_version not in supported_versions:
        raise VersionNegotiationError("active_version must be supported locally")
    return {
        "type": VERSION_HELLO_TYPE,
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "supported_versions": list(supported_versions),
        "active_version": active_version,
    }


def validate_version_hello(message):
    """Validate an exact, bounded version envelope without selecting a version."""
    if not isinstance(message, dict) or set(message) != VERSION_HELLO_FIELDS:
        raise VersionNegotiationError("Malformed VERSION_HELLO")
    if message["type"] != VERSION_HELLO_TYPE:
        raise VersionNegotiationError("Expected VERSION_HELLO")
    if message["network"] != NETWORK or message["chain_id"] != CHAIN_ID:
        raise VersionNegotiationError("Version envelope network or chain mismatch")
    _validate_supported_versions(message["supported_versions"])
    _validate_version(message["active_version"], "active_version")
    if message["active_version"] not in message["supported_versions"]:
        raise VersionNegotiationError("Remote active_version is not in its supported list")
    return True


def negotiate_version(*, local_active_version, local_supported_versions,
                       remote_message):
    """Select only the locally configured active version after strict checks.

    Both peers must advertise the same active version. A remote supported list
    never authorizes a local upgrade or downgrade.
    """
    local = create_version_hello(
        active_version=local_active_version,
        supported_versions=local_supported_versions,
    )
    validate_version_hello(remote_message)
    if remote_message["active_version"] != local_active_version:
        raise VersionNegotiationError("Active protocol version mismatch; downgrade rejected")
    if local_active_version not in remote_message["supported_versions"]:
        raise VersionNegotiationError("Remote peer does not support the local active version")
    return {"network": NETWORK, "chain_id": CHAIN_ID,
            "protocol_version": local_active_version,
            "local": local, "remote": remote_message}
