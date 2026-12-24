"""Experimental protocol-v4 genesis manifest helpers; no frozen genesis is set."""
import hashlib
import json

from mg_chain_numeric import UINT256_MAX, NumericEncodingError, parse_uint256
from mg_chain_signed_transaction_v4 import (
    ADDRESS_RE, CHAIN_ID, NETWORK, PROTOCOL_VERSION,
)
from mg_chain_state_v4 import V4StateError, state_root_v4, validate_state_v4

GENESIS_DOMAIN_V4 = b"MG-CHAIN-GENESIS-v4\x00"
MANIFEST_FIELDS = {
    "network", "chain_id", "protocol_version", "total_supply", "allocations",
}


class V4GenesisError(ValueError):
    """Malformed or inconsistent protocol-v4 genesis candidate."""


def _canonical_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V4GenesisError("Genesis is not canonical JSON data") from error


def build_genesis_manifest_v4(*, total_supply, allocations):
    """Build an unfrozen V4 manifest; supply must exactly equal allocations."""
    try:
        supply = parse_uint256(total_supply)
    except NumericEncodingError as error:
        raise V4GenesisError("Total supply must be a canonical uint256 string") from error
    if not isinstance(allocations, dict) or not allocations:
        raise V4GenesisError("Genesis allocations must be a non-empty address map")
    normalized = {}
    total = 0
    for address, amount in allocations.items():
        if not isinstance(address, str) or not ADDRESS_RE.fullmatch(address):
            raise V4GenesisError("Genesis allocation address must be a canonical MG4 address")
        try:
            units = parse_uint256(amount)
        except NumericEncodingError as error:
            raise V4GenesisError("Allocation must be a canonical uint256 string") from error
        if units == 0:
            raise V4GenesisError("Zero-value genesis allocations are not allowed")
        total += units
        if total > UINT256_MAX:
            raise V4GenesisError("Genesis allocation sum exceeds uint256")
        normalized[address] = amount
    if total != supply:
        raise V4GenesisError("Genesis allocation sum does not equal total supply")
    return {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "total_supply": total_supply,
        "allocations": dict(sorted(normalized.items())),
    }


def validate_genesis_manifest_v4(manifest):
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_FIELDS:
        raise V4GenesisError("Malformed V4 genesis manifest fields")
    if (manifest["network"] != NETWORK or type(manifest["chain_id"]) is not int
            or manifest["chain_id"] != CHAIN_ID
            or type(manifest["protocol_version"]) is not int
            or manifest["protocol_version"] != PROTOCOL_VERSION):
        raise V4GenesisError("Genesis network, chain ID, or protocol mismatch")
    expected = build_genesis_manifest_v4(
        total_supply=manifest["total_supply"], allocations=manifest["allocations"]
    )
    if expected != manifest:
        raise V4GenesisError("Genesis manifest is not canonical")
    return True


def genesis_state_v4(manifest):
    validate_genesis_manifest_v4(manifest)
    state = {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "total_supply": manifest["total_supply"],
        "accounts": {
            address: {"balance": amount, "nonce": "0"}
            for address, amount in manifest["allocations"].items()
        },
    }
    try:
        validate_state_v4(state)
    except V4StateError as error:
        raise V4GenesisError("Genesis state failed V4 validation") from error
    return state


def genesis_hash_v4(manifest):
    validate_genesis_manifest_v4(manifest)
    return hashlib.sha256(
        GENESIS_DOMAIN_V4 + _canonical_bytes(manifest)
    ).hexdigest()


def genesis_state_root_v4(manifest):
    return state_root_v4(genesis_state_v4(manifest))
