"""MG-CHAIN experimental canonical block-envelope checks.

This validates a narrow, deterministic data envelope only. It does not validate
transaction business rules, execute state transitions, verify proposer authority,
or commit/finalize a block.
"""
import hashlib
import json
import re

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
BLOCK_DOMAIN = b"MG-CHAIN-BLOCK-ENVELOPE-v1\x00"
MAX_BLOCK_BYTES = 1_048_576
MAX_TRANSACTIONS = 10_000
MAX_JSON_DEPTH = 32
MAX_SAFE_INTEGER = (2 ** 53) - 1
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
PEER_ID_RE = re.compile(r"^mgp1-[0-9a-f]{64}$")
TX_TYPE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
BLOCK_FIELDS = {
    "network", "chain_id", "height", "parent_hash",
    "proposer_id", "transactions", "block_hash",
}
TX_FIELDS = {"tx_id", "type", "payload"}


class BlockValidationError(ValueError):
    """Raised when an experimental block envelope is malformed."""


def _canonical_json(value):
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise BlockValidationError("Block contains non-canonical JSON data") from error


def _check_json_value(value, depth=0):
    if depth > MAX_JSON_DEPTH:
        raise BlockValidationError("Transaction payload exceeds maximum nesting depth")
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > MAX_SAFE_INTEGER:
            raise BlockValidationError("Transaction integer exceeds safe range")
        return
    if isinstance(value, float):
        raise BlockValidationError("Floating-point values are not allowed in transactions")
    if isinstance(value, list):
        for item in value:
            _check_json_value(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise BlockValidationError("Transaction object keys must be strings")
            _check_json_value(item, depth + 1)
        return
    raise BlockValidationError("Unsupported transaction payload value")


def transaction_id(tx_type, payload):
    if not isinstance(tx_type, str) or not TX_TYPE_RE.fullmatch(tx_type):
        raise BlockValidationError("Invalid transaction type")
    if not isinstance(payload, dict):
        raise BlockValidationError("Transaction payload must be an object")
    _check_json_value(payload)
    digest = hashlib.sha256(
        b"MG-CHAIN-TRANSACTION-v1\x00"
        + _canonical_json({"type": tx_type, "payload": payload})
    ).hexdigest()
    return digest


def _block_hash_fields(block):
    fields = {key: block[key] for key in BLOCK_FIELDS if key != "block_hash"}
    return hashlib.sha256(BLOCK_DOMAIN + _canonical_json(fields)).hexdigest()


def validate_block_envelope(block, *, expected_height, expected_parent_hash):
    """Check canonical envelope structure and linkage; no state transition occurs."""
    if not isinstance(block, dict) or set(block) != BLOCK_FIELDS:
        raise BlockValidationError("Malformed block fields")
    if block["network"] != NETWORK or type(block["chain_id"]) is not int or block["chain_id"] != CHAIN_ID:
        raise BlockValidationError("Wrong network or chain ID")
    if (type(block["height"]) is not int or block["height"] < 1
            or type(expected_height) is not int or block["height"] != expected_height):
        raise BlockValidationError("Unexpected block height")
    if (not isinstance(expected_parent_hash, str)
            or not HASH_RE.fullmatch(expected_parent_hash)
            or block["parent_hash"] != expected_parent_hash):
        raise BlockValidationError("Unexpected parent hash")
    if not isinstance(block["proposer_id"], str) or not PEER_ID_RE.fullmatch(block["proposer_id"]):
        raise BlockValidationError("Invalid proposer identity")
    if not isinstance(block["transactions"], list) or len(block["transactions"]) > MAX_TRANSACTIONS:
        raise BlockValidationError("Invalid transaction list or transaction count limit exceeded")

    seen = set()
    for tx in block["transactions"]:
        if not isinstance(tx, dict) or set(tx) != TX_FIELDS:
            raise BlockValidationError("Malformed transaction")
        if not isinstance(tx["type"], str) or not TX_TYPE_RE.fullmatch(tx["type"]):
            raise BlockValidationError("Invalid transaction type")
        if not isinstance(tx["payload"], dict):
            raise BlockValidationError("Transaction payload must be an object")
        expected_tx_id = transaction_id(tx["type"], tx["payload"])
        if tx["tx_id"] != expected_tx_id:
            raise BlockValidationError("Transaction ID mismatch")
        if tx["tx_id"] in seen:
            raise BlockValidationError("Duplicate transaction ID")
        seen.add(tx["tx_id"])

    encoded = _canonical_json({key: block[key] for key in BLOCK_FIELDS})
    if len(encoded) > MAX_BLOCK_BYTES:
        raise BlockValidationError("Block exceeds maximum encoded size")
    if not isinstance(block["block_hash"], str) or not HASH_RE.fullmatch(block["block_hash"]):
        raise BlockValidationError("Invalid block hash format")
    calculated_hash = _block_hash_fields(block)
    if block["block_hash"] != calculated_hash:
        raise BlockValidationError("Block hash mismatch")

    return {
        "valid": True,
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "height": block["height"],
        "block_hash": calculated_hash,
        "transaction_count": len(block["transactions"]),
        "state_transition_executed": False,
        "committed": False,
        "finalized": False,
    }
