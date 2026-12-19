"""Offline verifier for the proposed V2 independent witness head-pin quorum.

This module verifies Ed25519 signatures against a caller-supplied trust bundle.
It does not contact witnesses, persist monotonic state, authenticate the trust
bundle's provenance, or establish rollback resistance or chain finality.
"""
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


WITNESS_COUNT_V2 = 4
WITNESS_QUORUM_V2 = 3
_PIN_FIELDS = {"chain_id", "genesis_hash", "sequence", "record_hash"}
_SIGNATURE_FIELDS = {"witness_id", "signature"}
_HEX_32 = re.compile(r"[0-9a-f]{64}")
_HEX_64 = re.compile(r"[0-9a-f]{128}")
_DOMAIN = b"MG-CHAIN-V2-WITNESS-HEAD-PIN\x00"


class V2WitnessQuorumError(ValueError):
    """Witness trust bundle or signed quorum evidence is invalid."""


def _canonical_pin_bytes(pin, *, expected_chain_id, expected_genesis_hash):
    if not isinstance(pin, dict) or set(pin) != _PIN_FIELDS:
        raise V2WitnessQuorumError("Head pin has an invalid schema")
    if (type(expected_chain_id) is not int
            or type(pin["chain_id"]) is not int
            or pin["chain_id"] != expected_chain_id):
        raise V2WitnessQuorumError("Head pin chain ID mismatch")
    if (not isinstance(expected_genesis_hash, str)
            or not _HEX_32.fullmatch(expected_genesis_hash)
            or not isinstance(pin["genesis_hash"], str)
            or pin["genesis_hash"] != expected_genesis_hash):
        raise V2WitnessQuorumError("Head pin genesis identity mismatch")
    if type(pin["sequence"]) is not int or pin["sequence"] < 0:
        raise V2WitnessQuorumError("Head pin sequence is invalid")
    if (not isinstance(pin["record_hash"], str)
            or not _HEX_32.fullmatch(pin["record_hash"])):
        raise V2WitnessQuorumError("Head pin record hash is invalid")
    canonical = {
        "chain_id": pin["chain_id"],
        "genesis_hash": pin["genesis_hash"],
        "sequence": pin["sequence"],
        "record_hash": pin["record_hash"],
    }
    try:
        encoded = json.dumps(
            canonical, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V2WitnessQuorumError("Head pin cannot be canonically encoded") from error
    return canonical, _DOMAIN + encoded


def verify_witness_quorum_v2(
    pin, signatures, trusted_witness_public_keys, *,
    expected_chain_id, expected_genesis_hash,
):
    """Verify a 3-of-4 Ed25519 quorum over one canonical head pin.

    trusted_witness_public_keys maps exactly four stable witness IDs to raw
    32-byte Ed25519 public keys. The four public keys must be distinct.
    signatures is a list of exact {witness_id, signature} objects, with
    64-byte signatures encoded as lowercase hexadecimal. Every supplied
    signature must be valid; duplicate or unknown identities are rejected.
    """
    canonical_pin, message = _canonical_pin_bytes(
        pin, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    if (not isinstance(trusted_witness_public_keys, dict)
            or len(trusted_witness_public_keys) != WITNESS_COUNT_V2):
        raise V2WitnessQuorumError("Trust bundle must contain exactly four witnesses")

    public_keys = {}
    seen_key_bytes = set()
    for witness_id, raw_key in trusted_witness_public_keys.items():
        if (not isinstance(witness_id, str) or not witness_id.strip()
                or len(witness_id) > 128):
            raise V2WitnessQuorumError("Trust bundle contains an invalid witness ID")
        if not isinstance(raw_key, bytes) or len(raw_key) != 32:
            raise V2WitnessQuorumError("Witness public key must be 32 raw bytes")
        if raw_key in seen_key_bytes:
            raise V2WitnessQuorumError("Trust bundle contains duplicate public keys")
        seen_key_bytes.add(raw_key)
        try:
            public_keys[witness_id] = Ed25519PublicKey.from_public_bytes(raw_key)
        except (TypeError, ValueError) as error:
            raise V2WitnessQuorumError("Witness public key is malformed") from error

    if not isinstance(signatures, list) or not (
        WITNESS_QUORUM_V2 <= len(signatures) <= WITNESS_COUNT_V2
    ):
        raise V2WitnessQuorumError("At least three and at most four signatures are required")

    accepted = []
    seen = set()
    for item in signatures:
        if not isinstance(item, dict) or set(item) != _SIGNATURE_FIELDS:
            raise V2WitnessQuorumError("Witness signature entry has an invalid schema")
        witness_id = item["witness_id"]
        signature_hex = item["signature"]
        if not isinstance(witness_id, str) or witness_id not in public_keys:
            raise V2WitnessQuorumError("Signature references an unknown witness")
        if witness_id in seen:
            raise V2WitnessQuorumError("Duplicate witness identity in quorum evidence")
        if not isinstance(signature_hex, str) or not _HEX_64.fullmatch(signature_hex):
            raise V2WitnessQuorumError("Witness signature must be 64-byte lowercase hex")
        try:
            public_keys[witness_id].verify(bytes.fromhex(signature_hex), message)
        except (InvalidSignature, ValueError) as error:
            raise V2WitnessQuorumError("Witness signature verification failed") from error
        seen.add(witness_id)
        accepted.append(witness_id)

    if len(seen) < WITNESS_QUORUM_V2:
        raise V2WitnessQuorumError("Witness signature quorum was not reached")

    return {
        "quorum_verified": True,
        "chain_id": canonical_pin["chain_id"],
        "genesis_hash": canonical_pin["genesis_hash"],
        "sequence": canonical_pin["sequence"],
        "record_hash": canonical_pin["record_hash"],
        "signer_ids": sorted(accepted),
        "signature_count": len(accepted),
        "required_quorum": WITNESS_QUORUM_V2,
        "witness_count": WITNESS_COUNT_V2,
        "trust_bundle_provenance_independently_authenticated": False,
        "witness_state_independence_established": False,
        "rollback_resistant": False,
        "finalized": False,
    }
