"""Fail-closed boundary for future MG-CHAIN multi-host experiments.

This module performs configuration and activation checks only. It does not open
sockets, accept public addresses in the existing runtimes, or change the
loopback-only transport implementations.
"""
import ipaddress

from mg_chain_activation import (
    ActivationBlockedError,
    REQUIRED_GATES,
    require_activation,
)
from mg_chain_consensus_votes_v4 import V4VoteError, verify_vote_v4
from mg_chain_peer_protocol import PeerProtocolError, encode_frame


class MultiHostBoundaryError(ActivationBlockedError):
    """Invalid or blocked multi-host network configuration."""


def _public_unicast_ip(host):
    if not isinstance(host, str) or not host:
        raise MultiHostBoundaryError("Host must be a literal IP address")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise MultiHostBoundaryError("Host must be a literal IP address") from error
    if (
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_unspecified
        or address.is_multicast
        or address.is_reserved
    ):
        raise MultiHostBoundaryError("Host must be public unicast")
    return str(address)


def validate_multi_host_config(config):
    """Validate an explicitly staged multi-host configuration without starting I/O."""
    if not isinstance(config, dict):
        raise MultiHostBoundaryError("Multi-host configuration must be an object")

    required_fields = {
        "environment",
        "gates",
        "bootstrap_hosts",
        "validator_peer_ids",
        "observer_peer_ids",
        "tls_trust_anchor",
    }
    if set(config) != required_fields:
        raise MultiHostBoundaryError(
            "Multi-host configuration requires exactly "
            + ", ".join(sorted(required_fields))
        )

    environment = config["environment"]
    if environment not in {"public-testnet", "mainnet"}:
        raise MultiHostBoundaryError("Unsupported multi-host environment")

    gates = config["gates"]
    if not isinstance(gates, dict):
        raise MultiHostBoundaryError("Activation gates must be an object")
    unknown_gates = set(gates) - set(REQUIRED_GATES) - {"external_audit_complete"}
    if unknown_gates:
        raise MultiHostBoundaryError("Unknown activation gate present")
    try:
        require_activation(gates, environment=environment)
    except ActivationBlockedError as error:
        raise MultiHostBoundaryError(str(error)) from error

    bootstrap_hosts = config["bootstrap_hosts"]
    if not isinstance(bootstrap_hosts, list) or not 1 <= len(bootstrap_hosts) <= 8:
        raise MultiHostBoundaryError("Configure between 1 and 8 bootstrap hosts")
    normalized_hosts = []
    for endpoint in bootstrap_hosts:
        if not isinstance(endpoint, dict) or set(endpoint) != {"host", "port"}:
            raise MultiHostBoundaryError("Malformed bootstrap endpoint")
        host = _public_unicast_ip(endpoint["host"])
        port = endpoint["port"]
        if type(port) is not int or not 1 <= port <= 65535:
            raise MultiHostBoundaryError("Bootstrap peer port must be between 1 and 65535")
        normalized_hosts.append({"host": host, "port": port})

    validator_peer_ids = config["validator_peer_ids"]
    observer_peer_ids = config["observer_peer_ids"]
    if not isinstance(validator_peer_ids, list) or not 4 <= len(validator_peer_ids) <= 32:
        raise MultiHostBoundaryError("A staged network requires 4 to 32 validator peer IDs")
    if not isinstance(observer_peer_ids, list) or not 1 <= len(observer_peer_ids) <= 32:
        raise MultiHostBoundaryError("Configure between 1 and 32 observer peer IDs")

    peer_ids = validator_peer_ids + observer_peer_ids
    if (
        len(set(peer_ids)) != len(peer_ids)
        or any(not isinstance(peer_id, str)
               or len(peer_id) != 69
               or not peer_id.startswith("mgp1-")
               or any(char not in "0123456789abcdef" for char in peer_id[5:])
               for peer_id in peer_ids)
    ):
        raise MultiHostBoundaryError("Malformed or duplicated peer identity")

    trust_anchor = config["tls_trust_anchor"]
    if not isinstance(trust_anchor, dict) or set(trust_anchor) != {
        "type", "sha256",
    }:
        raise MultiHostBoundaryError("Explicit TLS trust anchor is required")
    if trust_anchor["type"] != "sha256":
        raise MultiHostBoundaryError("Unsupported TLS trust-anchor type")
    if (
        not isinstance(trust_anchor["sha256"], str)
        or len(trust_anchor["sha256"]) != 64
        or any(char not in "0123456789abcdef" for char in trust_anchor["sha256"])
    ):
        raise MultiHostBoundaryError("Malformed TLS trust-anchor SHA-256")

    return {
        "activated": True,
        "environment": environment,
        "bootstrap_hosts": normalized_hosts,
        "validator_peer_ids": tuple(validator_peer_ids),
        "observer_peer_ids": tuple(observer_peer_ids),
        "tls_trust_anchor": dict(trust_anchor),
        "public_network": True,
        "loopback_runtime_unchanged": True,
    }


def validate_public_phase_batch(
    votes,
    validator_public_keys,
    *,
    validator_set_epoch,
    max_votes=32,
):
    """Validate one bounded public-phase batch without network or storage I/O."""
    if not isinstance(votes, list) or not 1 <= len(votes) <= max_votes:
        raise MultiHostBoundaryError("Public phase batch size is out of bounds")
    if type(max_votes) is not int or not 1 <= max_votes <= 32:
        raise MultiHostBoundaryError("Public phase max_votes must be from 1 to 32")

    target = None
    seen_validators = set()
    normalized_votes = []
    for vote in votes:
        try:
            verify_vote_v4(
                vote,
                validator_public_keys,
                expected_validator_set_epoch=validator_set_epoch,
            )
        except V4VoteError as error:
            raise MultiHostBoundaryError(
                "Public phase vote failed verification"
            ) from error

        packet = {"type": "PHASE_VOTE", "vote": vote}
        try:
            encode_frame(packet)
        except PeerProtocolError as error:
            raise MultiHostBoundaryError(
                "Public phase packet exceeds the frame format"
            ) from error

        vote_target = (
            vote["height"],
            vote["round"],
            vote["phase"],
            vote["block_hash"],
            vote["parent_hash"],
        )
        if target is None:
            target = vote_target
        elif vote_target != target:
            raise MultiHostBoundaryError(
                "Public phase batch contains conflicting targets"
            )

        validator_id = vote["validator_id"]
        if validator_id in seen_validators:
            raise MultiHostBoundaryError(
                "Duplicate validator evidence in public phase batch"
            )
        seen_validators.add(validator_id)
        normalized_votes.append(vote)

    return {
        "valid": True,
        "vote_count": len(normalized_votes),
        "target": {
            "height": target[0],
            "round": target[1],
            "phase": target[2],
            "block_hash": target[3],
            "parent_hash": target[4],
        },
    }
