"""Experimental V4 block envelope for signed transfers; no consensus/finality."""
import hashlib
import json
import re

from mg_chain_signed_transaction_v4 import (
    CHAIN_ID, NETWORK, PROTOCOL_VERSION, SignedTransactionV4Error,
    verify_signed_transfer_v4,
)
from mg_chain_state_v4 import V4StateError, execute_transactions_v4

BLOCK_DOMAIN_V4 = b"MG-CHAIN-BLOCK-v4\x00"
BLOCK_FIELDS = {
    "network", "chain_id", "protocol_version", "height", "parent_hash",
    "proposer_id", "transactions", "block_hash",
}
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
PROPOSER_RE = re.compile(r"^mgp1-[0-9a-f]{64}$")
MAX_BLOCK_BYTES = 2 * 1024 * 1024
MAX_TRANSACTIONS = 10000


class V4BlockError(ValueError):
    """Malformed or invalid protocol-v4 block candidate."""


def _canonical_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V4BlockError("Block is not canonical JSON data") from error


def _block_hash(block):
    body = {key: value for key, value in block.items() if key != "block_hash"}
    return hashlib.sha256(BLOCK_DOMAIN_V4 + _canonical_bytes(body)).hexdigest()


def build_block_v4(*, height, parent_hash, proposer_id, transactions):
    if type(height) is not int or height < 1:
        raise V4BlockError("Block height must be a positive integer")
    if not isinstance(parent_hash, str) or not HASH_RE.fullmatch(parent_hash):
        raise V4BlockError("Parent hash must be 32-byte lowercase hex")
    if not isinstance(proposer_id, str) or not PROPOSER_RE.fullmatch(proposer_id):
        raise V4BlockError("Invalid V4 proposer identity")
    if not isinstance(transactions, list) or len(transactions) > MAX_TRANSACTIONS:
        raise V4BlockError("Invalid V4 transaction list")
    block = {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "height": height,
        "parent_hash": parent_hash,
        "proposer_id": proposer_id,
        "transactions": transactions,
    }
    block["block_hash"] = _block_hash(block)
    validate_block_v4(
        block, expected_height=height, expected_parent_hash=parent_hash
    )
    return block


def validate_block_v4(block, *, expected_height, expected_parent_hash):
    if not isinstance(block, dict) or set(block) != BLOCK_FIELDS:
        raise V4BlockError("Malformed V4 block fields")
    if (block["network"] != NETWORK or type(block["chain_id"]) is not int
            or block["chain_id"] != CHAIN_ID
            or type(block["protocol_version"]) is not int
            or block["protocol_version"] != PROTOCOL_VERSION):
        raise V4BlockError("Wrong V4 network, chain ID, or protocol")
    if (type(block["height"]) is not int or type(expected_height) is not int
            or block["height"] != expected_height or block["height"] < 1):
        raise V4BlockError("Unexpected V4 block height")
    if (not isinstance(expected_parent_hash, str)
            or not HASH_RE.fullmatch(expected_parent_hash)
            or block["parent_hash"] != expected_parent_hash):
        raise V4BlockError("Unexpected V4 parent hash")
    if not isinstance(block["proposer_id"], str) or not PROPOSER_RE.fullmatch(block["proposer_id"]):
        raise V4BlockError("Invalid V4 proposer identity")
    transactions = block["transactions"]
    if not isinstance(transactions, list) or len(transactions) > MAX_TRANSACTIONS:
        raise V4BlockError("Invalid V4 transaction list")
    seen = set()
    try:
        for transaction in transactions:
            result = verify_signed_transfer_v4(transaction)
            if result["transaction_id"] in seen:
                raise V4BlockError("Duplicate V4 transaction intent")
            seen.add(result["transaction_id"])
    except SignedTransactionV4Error as error:
        raise V4BlockError("Invalid signed transaction in V4 block") from error
    encoded = _canonical_bytes(block)
    if len(encoded) > MAX_BLOCK_BYTES:
        raise V4BlockError("V4 block exceeds maximum encoded size")
    if not isinstance(block["block_hash"], str) or not HASH_RE.fullmatch(block["block_hash"]):
        raise V4BlockError("Invalid V4 block hash")
    calculated = _block_hash(block)
    if calculated != block["block_hash"]:
        raise V4BlockError("V4 block hash mismatch")
    return {
        "valid": True,
        "protocol_version": PROTOCOL_VERSION,
        "height": block["height"],
        "block_hash": calculated,
        "transaction_count": len(transactions),
        "committed": False,
        "finalized": False,
    }


def execute_block_v4(block, state, *, expected_height, expected_parent_hash):
    envelope = validate_block_v4(
        block, expected_height=expected_height,
        expected_parent_hash=expected_parent_hash,
    )
    try:
        execution = execute_transactions_v4(state, block["transactions"])
    except V4StateError as error:
        raise V4BlockError("V4 block state execution failed") from error
    return {
        "valid": True,
        "protocol_version": PROTOCOL_VERSION,
        "height": envelope["height"],
        "block_hash": envelope["block_hash"],
        "transaction_count": envelope["transaction_count"],
        "state": execution["state"],
        "state_root": execution["state_root"],
        "supply_conserved": execution["supply_conserved"],
        "committed": False,
        "finalized": False,
    }
