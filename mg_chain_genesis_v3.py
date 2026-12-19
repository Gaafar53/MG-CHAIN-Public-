"""Local/test-only deterministic protocol-v3 genesis manifest and state.

This module creates detached candidate data only. It does not activate a chain,
write a database, enroll live validators, or establish finality.
"""
import copy
import hashlib
import json
import re

from mg_chain_numeric import NumericEncodingError, parse_uint256
from mg_chain_consensus_votes_v3 import (
    V3VoteError, validator_id_v3, validator_set_hash_v3,
)

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 3
TOKEN_SYMBOL = "MG"
TOKEN_DECIMALS = 18
GENESIS_DOMAIN_V3 = b"MG-CHAIN-GENESIS-MANIFEST-v3\\x00"
STATE_DOMAIN_V3 = b"MG-CHAIN-GENESIS-STATE-v3\\x00"
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
TEST_ACCOUNT_RE = re.compile(r"^mg3-test-[a-z0-9][a-z0-9-]{0,47}$")
FIELDS = {
    "network", "chain_id", "protocol_version", "token", "total_supply",
    "allocations", "validators", "validator_set_epoch", "validator_set_hash",
    "activation_height", "canonicalization", "hash_algorithm",
}


class V3GenesisError(ValueError):
    """Invalid local V3 genesis candidate."""


def _canonical_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V3GenesisError("Value is not canonical JSON data") from error


def _validate_allocations(total_supply, allocations):
    try:
        supply = parse_uint256(total_supply)
    except NumericEncodingError as error:
        raise V3GenesisError("Total supply must be a canonical uint256 string") from error
    if not isinstance(allocations, dict) or not allocations:
        raise V3GenesisError("At least one explicit test allocation is required")
    normalized = {}
    total = 0
    for account, amount in allocations.items():
        if not isinstance(account, str) or not TEST_ACCOUNT_RE.fullmatch(account):
            raise V3GenesisError("Only explicit mg3-test-* account identifiers are accepted")
        try:
            value = parse_uint256(amount)
        except NumericEncodingError as error:
            raise V3GenesisError("Allocation must be a canonical uint256 string") from error
        normalized[account] = str(value)
        total += value
        if total > supply:
            raise V3GenesisError("Allocations exceed total supply")
    if total != supply:
        raise V3GenesisError("Explicit test allocations must equal total supply")
    return str(supply), dict(sorted(normalized.items()))


def build_genesis_manifest_v3(*, total_supply, allocations,
                              validator_public_keys, activation_height=1):
    supply, normalized_allocations = _validate_allocations(total_supply, allocations)
    if type(activation_height) is not int or activation_height < 1:
        raise V3GenesisError("Activation height must be a positive integer")
    if not isinstance(validator_public_keys, dict):
        raise V3GenesisError("Validator public-key mapping is required")
    try:
        validator_set_hash = validator_set_hash_v3(0, validator_public_keys)
        validators = {}
        for identity, der in validator_public_keys.items():
            if identity != validator_id_v3(der):
                raise V3GenesisError("Validator identity/public-key mismatch")
            validators[identity] = der.hex()
    except (V3VoteError, TypeError, AttributeError) as error:
        raise V3GenesisError("Invalid V3 validator set") from error
    manifest = {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "token": {"symbol": TOKEN_SYMBOL, "decimals": TOKEN_DECIMALS},
        "total_supply": supply,
        "allocations": normalized_allocations,
        "validators": dict(sorted(validators.items())),
        "validator_set_epoch": 0,
        "validator_set_hash": validator_set_hash,
        "activation_height": activation_height,
        "canonicalization": "json-sort-keys-compact-ascii-v1",
        "hash_algorithm": "sha256-domain-separated-v3",
    }
    validate_genesis_manifest_v3(manifest)
    return manifest


def validate_genesis_manifest_v3(manifest):
    if not isinstance(manifest, dict) or set(manifest) != FIELDS:
        raise V3GenesisError("Malformed V3 genesis manifest fields")
    if (manifest["network"] != NETWORK or type(manifest["chain_id"]) is not int
            or manifest["chain_id"] != CHAIN_ID
            or type(manifest["protocol_version"]) is not int
            or manifest["protocol_version"] != PROTOCOL_VERSION):
        raise V3GenesisError("Wrong network, chain ID, or protocol version")
    if manifest["token"] != {"symbol": TOKEN_SYMBOL, "decimals": TOKEN_DECIMALS}:
        raise V3GenesisError("Unsupported native token definition")
    if type(manifest["activation_height"]) is not int or manifest["activation_height"] < 1:
        raise V3GenesisError("Invalid activation height")
    if type(manifest["validator_set_epoch"]) is not int or manifest["validator_set_epoch"] != 0:
        raise V3GenesisError("Genesis validator epoch must be zero")
    if manifest["canonicalization"] != "json-sort-keys-compact-ascii-v1":
        raise V3GenesisError("Unsupported canonicalization")
    if manifest["hash_algorithm"] != "sha256-domain-separated-v3":
        raise V3GenesisError("Unsupported V3 hash algorithm")
    _validate_allocations(manifest["total_supply"], manifest["allocations"])
    encoded = manifest["validators"]
    if not isinstance(encoded, dict) or len(encoded) < 4 or (len(encoded) - 1) % 3:
        raise V3GenesisError("Validator count must satisfy N = 3f + 1 and N >= 4")
    public = {}
    for identity, der_hex in encoded.items():
        if (not isinstance(identity, str) or not isinstance(der_hex, str)
                or not der_hex or len(der_hex) > 2048
                or not re.fullmatch(r"(?:[0-9a-f]{2})+", der_hex)):
            raise V3GenesisError("Malformed validator public-key entry")
        try:
            der = bytes.fromhex(der_hex)
            actual = validator_id_v3(der)
        except (V3VoteError, ValueError, TypeError) as error:
            raise V3GenesisError("Invalid canonical P-256 validator key") from error
        if identity != actual:
            raise V3GenesisError("Validator identity does not match public key")
        public[identity] = der
    try:
        expected = validator_set_hash_v3(0, public)
    except V3VoteError as error:
        raise V3GenesisError("Invalid validator set") from error
    if manifest["validator_set_hash"] != expected or not HASH_RE.fullmatch(
        str(manifest["validator_set_hash"])
    ):
        raise V3GenesisError("Validator-set hash mismatch")
    return True


def genesis_manifest_hash_v3(manifest):
    validate_genesis_manifest_v3(manifest)
    return hashlib.sha256(
        GENESIS_DOMAIN_V3 + _canonical_bytes(manifest)
    ).hexdigest()


def genesis_state_v3(manifest):
    """Derive a detached local candidate state; never persists or activates it."""
    validate_genesis_manifest_v3(manifest)
    return {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "total_supply": manifest["total_supply"],
        "accounts": {
            account: {"balance": amount, "nonce": "0"}
            for account, amount in sorted(manifest["allocations"].items())
        },
    }


def genesis_state_root_v3(state):
    if (not isinstance(state, dict) or state.get("network") != NETWORK
            or state.get("chain_id") != CHAIN_ID
            or state.get("protocol_version") != PROTOCOL_VERSION
            or not isinstance(state.get("accounts"), dict)):
        raise V3GenesisError("Invalid V3 genesis state")
    total_supply, allocations = _validate_allocations(
        state.get("total_supply"),
        {account: entry.get("balance") for account, entry in state["accounts"].items()
         if isinstance(entry, dict) and set(entry) == {"balance", "nonce"}
         and entry.get("nonce") == "0"},
    )
    if set(allocations) != set(state["accounts"]):
        raise V3GenesisError("Malformed V3 account state")
    canonical = {
        "network": NETWORK, "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "total_supply": total_supply,
        "accounts": {
            account: {"balance": allocations[account], "nonce": "0"}
            for account in sorted(allocations)
        },
    }
    return hashlib.sha256(STATE_DOMAIN_V3 + _canonical_bytes(canonical)).hexdigest()
