"""Offline coordinator for signed V2 witness-journal receipts.

This module verifies a 3-of-4 quorum over independently signed per-witness
journal receipts. It does not contact or advance witnesses, authenticate the
trust bundle, reconcile writes, or establish independent custody/finality.
"""
import hashlib
import json
import re
from collections import defaultdict

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mg_chain_witness_quorum_v2 import WITNESS_COUNT_V2, WITNESS_QUORUM_V2


_ENTRY_FIELDS = {
    "journal_sequence", "witness_id", "chain_id", "genesis_hash",
    "pin_sequence", "record_hash", "previous_entry_hash",
}
_RECEIPT_FIELDS = _ENTRY_FIELDS | {"signature", "entry_hash"}
_HEX_32 = re.compile(r"[0-9a-f]{64}")
_HEX_64 = re.compile(r"[0-9a-f]{128}")
_ENTRY_DOMAIN = b"MG-CHAIN-V2-WITNESS-JOURNAL-ENTRY\x00"
_HASH_DOMAIN = b"MG-CHAIN-V2-WITNESS-JOURNAL-HASH\x00"


class V2WitnessCoordinatorError(ValueError):
    """Invalid trust bundle, receipt evidence, or missing witness quorum."""


def _canonical_json(value):
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V2WitnessCoordinatorError("Receipt cannot be canonically encoded") from error


def _validate_trust_bundle(trusted_witness_public_keys):
    if (not isinstance(trusted_witness_public_keys, dict)
            or len(trusted_witness_public_keys) != WITNESS_COUNT_V2):
        raise V2WitnessCoordinatorError("Trust bundle must contain exactly four witnesses")
    public_keys = {}
    seen_keys = set()
    for witness_id, raw_key in trusted_witness_public_keys.items():
        if (not isinstance(witness_id, str) or not witness_id.strip()
                or len(witness_id) > 128):
            raise V2WitnessCoordinatorError("Trust bundle contains an invalid witness ID")
        if not isinstance(raw_key, bytes) or len(raw_key) != 32:
            raise V2WitnessCoordinatorError("Witness public key must be 32 raw bytes")
        if raw_key in seen_keys:
            raise V2WitnessCoordinatorError("Trust bundle contains duplicate public keys")
        seen_keys.add(raw_key)
        try:
            public_keys[witness_id] = Ed25519PublicKey.from_public_bytes(raw_key)
        except (TypeError, ValueError) as error:
            raise V2WitnessCoordinatorError("Witness public key is malformed") from error
    return public_keys


def _verify_receipt(receipt, public_keys, *, expected_chain_id, expected_genesis_hash):
    if not isinstance(receipt, dict) or set(receipt) != _RECEIPT_FIELDS:
        raise V2WitnessCoordinatorError("Witness receipt has an invalid schema")
    witness_id = receipt["witness_id"]
    if not isinstance(witness_id, str) or witness_id not in public_keys:
        raise V2WitnessCoordinatorError("Receipt references an unknown witness")
    if (type(receipt["journal_sequence"]) is not int
            or receipt["journal_sequence"] < 0
            or type(receipt["pin_sequence"]) is not int
            or receipt["pin_sequence"] < 0
            or receipt["journal_sequence"] != receipt["pin_sequence"]):
        raise V2WitnessCoordinatorError("Receipt sequence is invalid")
    if (type(receipt["chain_id"]) is not int
            or receipt["chain_id"] != expected_chain_id
            or not isinstance(receipt["genesis_hash"], str)
            or receipt["genesis_hash"] != expected_genesis_hash):
        raise V2WitnessCoordinatorError("Receipt chain identity mismatch")
    if (not isinstance(receipt["record_hash"], str)
            or not _HEX_32.fullmatch(receipt["record_hash"])):
        raise V2WitnessCoordinatorError("Receipt record hash is invalid")
    previous_hash = receipt["previous_entry_hash"]
    if previous_hash is not None and (
        not isinstance(previous_hash, str) or not _HEX_32.fullmatch(previous_hash)
    ):
        raise V2WitnessCoordinatorError("Receipt previous-entry hash is invalid")
    signature_hex = receipt["signature"]
    if not isinstance(signature_hex, str) or not _HEX_64.fullmatch(signature_hex):
        raise V2WitnessCoordinatorError("Receipt signature encoding is invalid")
    entry = {key: receipt[key] for key in _ENTRY_FIELDS}
    try:
        signature = bytes.fromhex(signature_hex)
        public_keys[witness_id].verify(signature, _ENTRY_DOMAIN + _canonical_json(entry))
    except (InvalidSignature, ValueError) as error:
        raise V2WitnessCoordinatorError("Witness receipt signature verification failed") from error
    calculated_hash = hashlib.sha256(
        _HASH_DOMAIN + _canonical_json(entry) + signature
    ).hexdigest()
    if (not isinstance(receipt["entry_hash"], str)
            or not _HEX_32.fullmatch(receipt["entry_hash"])
            or calculated_hash != receipt["entry_hash"]):
        raise V2WitnessCoordinatorError("Witness receipt entry hash mismatch")
    return {
        "witness_id": witness_id,
        "chain_id": receipt["chain_id"],
        "genesis_hash": receipt["genesis_hash"],
        "sequence": receipt["pin_sequence"],
        "record_hash": receipt["record_hash"],
        "journal_sequence": receipt["journal_sequence"],
        "entry_hash": calculated_hash,
    }


def coordinate_witness_receipts_v2(
    receipts, trusted_witness_public_keys, *,
    expected_chain_id, expected_genesis_hash,
):
    """Verify 3-of-4 matching signed receipts; never performs witness writes.

    A single valid but divergent receipt is retained as minority evidence and
    does not count toward another pin. Duplicate witness IDs are always rejected.
    Every supplied receipt must have a valid signature and exact schema.
    """
    if (type(expected_chain_id) is not int
            or not isinstance(expected_genesis_hash, str)
            or not _HEX_32.fullmatch(expected_genesis_hash)):
        raise V2WitnessCoordinatorError("Expected chain identity is invalid")
    public_keys = _validate_trust_bundle(trusted_witness_public_keys)
    if not isinstance(receipts, list) or not (
        WITNESS_QUORUM_V2 <= len(receipts) <= WITNESS_COUNT_V2
    ):
        raise V2WitnessCoordinatorError("Three or four witness receipts are required")

    seen = set()
    groups = defaultdict(list)
    for receipt in receipts:
        if not isinstance(receipt, dict):
            raise V2WitnessCoordinatorError("Witness receipt has an invalid schema")
        witness_id = receipt.get("witness_id")
        if not isinstance(witness_id, str):
            raise V2WitnessCoordinatorError("Receipt references an unknown witness")
        if witness_id in seen:
            raise V2WitnessCoordinatorError("Duplicate witness identity in receipt set")
        verified = _verify_receipt(
            receipt, public_keys, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
        seen.add(witness_id)
        key = (
            verified["chain_id"], verified["genesis_hash"],
            verified["sequence"], verified["record_hash"],
        )
        groups[key].append(verified)

    winners = [group for group in groups.values() if len(group) >= WITNESS_QUORUM_V2]
    if len(winners) != 1:
        raise V2WitnessCoordinatorError(
            "No unique three-of-four matching witness receipt quorum was reached"
        )
    winner = winners[0]
    return {
        "quorum_verified": True,
        "chain_id": winner[0]["chain_id"],
        "genesis_hash": winner[0]["genesis_hash"],
        "sequence": winner[0]["sequence"],
        "record_hash": winner[0]["record_hash"],
        "signer_ids": sorted(item["witness_id"] for item in winner),
        "signature_count": len(winner),
        "required_quorum": WITNESS_QUORUM_V2,
        "witness_count": WITNESS_COUNT_V2,
        "minority_receipt_count": len(receipts) - len(winner),
        "witness_state_independence_established": False,
        "rollback_resistant": False,
        "finalized": False,
    }
