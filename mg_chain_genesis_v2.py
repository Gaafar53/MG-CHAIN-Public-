"""Deterministic, isolated protocol-v2 genesis manifest candidate.

This module defines and hashes a candidate manifest. It does not activate v2,
write canonical chain state, or claim that listed validators are online.
"""
import copy
import hashlib
import json
import re

from mg_chain_certificate import CertificateError, validator_id
from mg_chain_numeric import NumericEncodingError, parse_uint256

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 2
TOKEN_SYMBOL = "MG"
TOKEN_DECIMALS = 18
GENESIS_DOMAIN = b"MG-CHAIN-GENESIS-MANIFEST-v2\x00"
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
ACCOUNT_RE = re.compile(r"^mg1-[a-z0-9][a-z0-9-]{2,59}$")
PEER_ID_RE = re.compile(r"^mgp1-[0-9a-f]{64}$")
MANIFEST_FIELDS = {
    "network", "chain_id", "protocol_version", "token",
    "total_supply", "allocations", "validators", "activation_height",
    "canonicalization", "hash_algorithm",
}


class GenesisManifestError(ValueError):
    """Raised when a protocol-v2 genesis manifest is invalid."""


def _canonical_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise GenesisManifestError("Manifest is not canonical JSON data") from error


def build_genesis_manifest(*, total_supply, allocations,
                           validator_public_keys, activation_height=1):
    """Build a candidate manifest from canonical amounts and actual P-256 keys."""
    try:
        supply = parse_uint256(total_supply)
    except NumericEncodingError as error:
        raise GenesisManifestError("Total supply must be a canonical uint256 string") from error
    if type(activation_height) is not int or activation_height < 1:
        raise GenesisManifestError("Activation height must be a positive integer")
    if not isinstance(allocations, dict) or not allocations:
        raise GenesisManifestError("Allocations must be a non-empty mapping")
    normalized_allocations = {}
    allocated = 0
    for account, amount in allocations.items():
        if not isinstance(account, str) or not ACCOUNT_RE.fullmatch(account):
            raise GenesisManifestError("Invalid allocation account")
        try:
            value = parse_uint256(amount)
        except NumericEncodingError as error:
            raise GenesisManifestError("Allocation amounts must be canonical uint256 strings") from error
        normalized_allocations[account] = str(value)
        allocated += value
        if allocated > supply:
            raise GenesisManifestError("Allocations exceed total supply")
    if allocated != supply:
        raise GenesisManifestError("Allocations must equal total supply")
    if (not isinstance(validator_public_keys, dict)
            or len(validator_public_keys) < 4
            or (len(validator_public_keys) - 1) % 3 != 0):
        raise GenesisManifestError("Validator set must satisfy N = 3f + 1, with N >= 4")
    validators = {}
    for identity, der in validator_public_keys.items():
        try:
            actual = validator_id(der)
        except (CertificateError, TypeError) as error:
            raise GenesisManifestError("Invalid validator public key") from error
        if identity != actual or not PEER_ID_RE.fullmatch(identity):
            raise GenesisManifestError("Validator identity does not match its public key")
        validators[identity] = der.hex()
    manifest = {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "token": {"symbol": TOKEN_SYMBOL, "decimals": TOKEN_DECIMALS},
        "total_supply": str(supply),
        "allocations": dict(sorted(normalized_allocations.items())),
        "validators": dict(sorted(validators.items())),
        "activation_height": activation_height,
        "canonicalization": "json-sort-keys-compact-ascii-v1",
        "hash_algorithm": "sha256-domain-separated-v1",
    }
    validate_genesis_manifest(manifest)
    return manifest


def validate_genesis_manifest(manifest):
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_FIELDS:
        raise GenesisManifestError("Malformed genesis manifest fields")
    if (manifest["network"] != NETWORK or type(manifest["chain_id"]) is not int
            or manifest["chain_id"] != CHAIN_ID
            or type(manifest["protocol_version"]) is not int
            or manifest["protocol_version"] != PROTOCOL_VERSION):
        raise GenesisManifestError("Wrong network, chain ID, or protocol version")
    if manifest["token"] != {"symbol": TOKEN_SYMBOL, "decimals": TOKEN_DECIMALS}:
        raise GenesisManifestError("Unsupported token definition")
    try:
        supply = parse_uint256(manifest["total_supply"])
    except NumericEncodingError as error:
        raise GenesisManifestError("Invalid total supply") from error
    if type(manifest["activation_height"]) is not int or manifest["activation_height"] < 1:
        raise GenesisManifestError("Invalid activation height")
    if manifest["canonicalization"] != "json-sort-keys-compact-ascii-v1":
        raise GenesisManifestError("Unsupported canonicalization identifier")
    if manifest["hash_algorithm"] != "sha256-domain-separated-v1":
        raise GenesisManifestError("Unsupported hash algorithm identifier")
    allocations = manifest["allocations"]
    if not isinstance(allocations, dict) or not allocations:
        raise GenesisManifestError("Invalid allocations")
    total = 0
    for account, amount in allocations.items():
        if not isinstance(account, str) or not ACCOUNT_RE.fullmatch(account):
            raise GenesisManifestError("Invalid allocation account")
        try:
            total += parse_uint256(amount)
        except NumericEncodingError as error:
            raise GenesisManifestError("Invalid allocation amount") from error
        if total > supply:
            raise GenesisManifestError("Allocations exceed supply")
    if total != supply:
        raise GenesisManifestError("Allocation total differs from supply")
    validators = manifest["validators"]
    if (not isinstance(validators, dict) or len(validators) < 4
            or (len(validators) - 1) % 3 != 0):
        raise GenesisManifestError("Invalid validator-set cardinality")
    for identity, encoded_der in validators.items():
        if (not isinstance(identity, str) or not PEER_ID_RE.fullmatch(identity)
                or not isinstance(encoded_der, str) or not encoded_der
                or len(encoded_der) > 2048 or not re.fullmatch(r"(?:[0-9a-f]{2})+", encoded_der)):
            raise GenesisManifestError("Malformed validator public key entry")
        try:
            actual = validator_id(bytes.fromhex(encoded_der))
        except (CertificateError, ValueError) as error:
            raise GenesisManifestError("Invalid validator public key entry") from error
        if actual != identity:
            raise GenesisManifestError("Validator public key identity mismatch")
    return True


def genesis_manifest_hash(manifest):
    validate_genesis_manifest(manifest)
    return hashlib.sha256(GENESIS_DOMAIN + _canonical_bytes(manifest)).hexdigest()


def genesis_state(manifest):
    """Return a detached v2 initial state; this is not a committed chain state."""
    validate_genesis_manifest(manifest)
    return {
        "protocol_version": 2,
        "accounts": {
            account: {"balance": amount, "nonce": "0"}
            for account, amount in sorted(manifest["allocations"].items())
        },
        "total_supply": manifest["total_supply"],
    }
