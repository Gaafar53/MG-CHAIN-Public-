"""MG-CHAIN protocol-v2 block and transfer-state prototype.

V2 uses canonical decimal strings for uint256 amounts/nonces and separate
hash domains. It does not alter or reinterpret any v1 hashes or databases.
This module is deterministic execution only; it does not sign, commit, or
finalize blocks.
"""
import copy
import hashlib
import json
import re

from mg_chain_numeric import (
    UINT256_MAX, NumericEncodingError, encode_uint256, parse_uint256,
)

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 2
BLOCK_DOMAIN = b"MG-CHAIN-BLOCK-ENVELOPE-v2\x00"
TX_DOMAIN = b"MG-CHAIN-TRANSACTION-v2\x00"
STATE_DOMAIN = b"MG-CHAIN-STATE-v2\x00"
MAX_BLOCK_BYTES = 1_048_576
MAX_TRANSACTIONS = 10_000
MAX_JSON_DEPTH = 32
ACCOUNT_RE = re.compile(r"^mg1-[a-z0-9][a-z0-9-]{2,59}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
PEER_ID_RE = re.compile(r"^mgp1-[0-9a-f]{64}$")
STATE_FIELDS = {"protocol_version", "accounts", "total_supply"}
ACCOUNT_FIELDS = {"balance", "nonce"}
BLOCK_FIELDS = {
    "network", "chain_id", "protocol_version", "height", "parent_hash",
    "proposer_id", "transactions", "block_hash",
}
TX_FIELDS = {"tx_id", "type", "payload"}
TRANSFER_FIELDS = {"sender", "recipient", "amount", "nonce"}


class V2ValidationError(ValueError):
    """Invalid protocol-v2 block, transaction, or state."""


def _canonical_bytes(value):
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V2ValidationError("Value is not canonical JSON data") from error


def _check_json_value(value, depth=0):
    if depth > MAX_JSON_DEPTH:
        raise V2ValidationError("Payload exceeds maximum nesting depth")
    if value is None or isinstance(value, (str, bool)):
        return
    if type(value) is int:
        if abs(value) > (2 ** 53) - 1:
            raise V2ValidationError("JSON integer exceeds safe metadata range")
        return
    if isinstance(value, float):
        raise V2ValidationError("Floating-point values are not allowed")
    if isinstance(value, list):
        for item in value:
            _check_json_value(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise V2ValidationError("Object keys must be strings")
            _check_json_value(item, depth + 1)
        return
    raise V2ValidationError("Unsupported JSON value")


def transaction_id_v2(tx_type, payload):
    if tx_type != "transfer" or not isinstance(payload, dict):
        raise V2ValidationError("Unsupported transaction type or payload")
    if set(payload) != TRANSFER_FIELDS:
        raise V2ValidationError("Malformed transfer payload")
    for field in ("sender", "recipient"):
        if not isinstance(payload[field], str) or not ACCOUNT_RE.fullmatch(payload[field]):
            raise V2ValidationError("Invalid transfer account")
    try:
        parse_uint256(payload["amount"])
        parse_uint256(payload["nonce"])
    except NumericEncodingError as error:
        raise V2ValidationError("Amount and nonce must be canonical uint256 strings") from error
    return hashlib.sha256(
        TX_DOMAIN + _canonical_bytes({"type": tx_type, "payload": payload})
    ).hexdigest()


def _block_hash(block):
    fields = {key: block[key] for key in BLOCK_FIELDS if key != "block_hash"}
    return hashlib.sha256(BLOCK_DOMAIN + _canonical_bytes(fields)).hexdigest()


def build_block_v2(*, height, parent_hash, proposer_id, transactions):
    """Build a canonical v2 envelope; caller must still validate proposer authority."""
    block = {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "height": height,
        "parent_hash": parent_hash,
        "proposer_id": proposer_id,
        "transactions": copy.deepcopy(transactions),
    }
    block["block_hash"] = _block_hash(block)
    return block


def validate_block_v2(block, *, expected_height, expected_parent_hash):
    if not isinstance(block, dict) or set(block) != BLOCK_FIELDS:
        raise V2ValidationError("Malformed v2 block fields")
    if (block["network"] != NETWORK or type(block["chain_id"]) is not int
            or block["chain_id"] != CHAIN_ID
            or type(block["protocol_version"]) is not int
            or block["protocol_version"] != PROTOCOL_VERSION):
        raise V2ValidationError("Wrong network, chain ID, or protocol version")
    if (type(block["height"]) is not int or block["height"] < 1
            or type(expected_height) is not int
            or block["height"] != expected_height):
        raise V2ValidationError("Unexpected block height")
    if (not isinstance(expected_parent_hash, str)
            or not HASH_RE.fullmatch(expected_parent_hash)
            or block["parent_hash"] != expected_parent_hash):
        raise V2ValidationError("Unexpected parent hash")
    if not isinstance(block["proposer_id"], str) or not PEER_ID_RE.fullmatch(block["proposer_id"]):
        raise V2ValidationError("Invalid proposer identity")
    if not isinstance(block["transactions"], list) or len(block["transactions"]) > MAX_TRANSACTIONS:
        raise V2ValidationError("Invalid transaction list")
    seen = set()
    for tx in block["transactions"]:
        if not isinstance(tx, dict) or set(tx) != TX_FIELDS:
            raise V2ValidationError("Malformed transaction envelope")
        expected_id = transaction_id_v2(tx["type"], tx["payload"])
        if tx["tx_id"] != expected_id or tx["tx_id"] in seen:
            raise V2ValidationError("Transaction ID mismatch or duplicate")
        seen.add(tx["tx_id"])
    encoded = _canonical_bytes(block)
    if len(encoded) > MAX_BLOCK_BYTES:
        raise V2ValidationError("Block exceeds maximum encoded size")
    if not isinstance(block["block_hash"], str) or not HASH_RE.fullmatch(block["block_hash"]):
        raise V2ValidationError("Invalid block hash")
    calculated = _block_hash(block)
    if calculated != block["block_hash"]:
        raise V2ValidationError("Block hash mismatch")
    return {"valid": True, "protocol_version": 2, "height": block["height"],
            "block_hash": calculated, "transaction_count": len(block["transactions"]),
            "committed": False, "finalized": False}


def validate_state_v2(state):
    if not isinstance(state, dict) or set(state) != STATE_FIELDS:
        raise V2ValidationError("Malformed v2 state fields")
    if type(state["protocol_version"]) is not int or state["protocol_version"] != 2:
        raise V2ValidationError("State protocol version mismatch")
    if not isinstance(state["accounts"], dict):
        raise V2ValidationError("Accounts must be an object")
    try:
        supply = parse_uint256(state["total_supply"])
        total = 0
        for address, account in state["accounts"].items():
            if not isinstance(address, str) or not ACCOUNT_RE.fullmatch(address):
                raise V2ValidationError("Invalid account address")
            if not isinstance(account, dict) or set(account) != ACCOUNT_FIELDS:
                raise V2ValidationError("Malformed account record")
            balance = parse_uint256(account["balance"])
            nonce = parse_uint256(account["nonce"])
            total += balance
            if total > UINT256_MAX:
                raise V2ValidationError("Account balances exceed uint256")
        if total != supply:
            raise V2ValidationError("Total supply does not equal account balances")
    except NumericEncodingError as error:
        raise V2ValidationError("State numeric values must be canonical uint256 strings") from error
    return True


def state_root_v2(state):
    validate_state_v2(state)
    return hashlib.sha256(STATE_DOMAIN + _canonical_bytes(state)).hexdigest()


def apply_transfer_v2(state, payload):
    validate_state_v2(state)
    if not isinstance(payload, dict) or set(payload) != TRANSFER_FIELDS:
        raise V2ValidationError("Malformed v2 transfer payload")
    sender, recipient = payload["sender"], payload["recipient"]
    if (not isinstance(sender, str) or not ACCOUNT_RE.fullmatch(sender)
            or not isinstance(recipient, str) or not ACCOUNT_RE.fullmatch(recipient)):
        raise V2ValidationError("Invalid sender or recipient account")
    try:
        amount = parse_uint256(payload["amount"])
        nonce = parse_uint256(payload["nonce"])
    except NumericEncodingError as error:
        raise V2ValidationError("Transfer amount and nonce must be uint256 strings") from error
    if amount == 0 or nonce == 0:
        raise V2ValidationError("Transfer amount and nonce must be positive")
    if sender not in state["accounts"]:
        raise V2ValidationError("Sender account does not exist")
    updated = copy.deepcopy(state)
    sender_record = updated["accounts"][sender]
    if nonce != parse_uint256(sender_record["nonce"]) + 1:
        raise V2ValidationError("Invalid sender nonce")
    if parse_uint256(sender_record["balance"]) < amount:
        raise V2ValidationError("Insufficient balance")
    sender_record["balance"] = encode_uint256(parse_uint256(sender_record["balance"]) - amount)
    sender_record["nonce"] = encode_uint256(nonce)
    recipient_record = updated["accounts"].setdefault(
        recipient, {"balance": "0", "nonce": "0"})
    new_balance = parse_uint256(recipient_record["balance"]) + amount
    if new_balance > UINT256_MAX:
        raise V2ValidationError("Recipient balance exceeds uint256")
    recipient_record["balance"] = encode_uint256(new_balance)
    validate_state_v2(updated)
    return updated


def execute_block_v2(block, state, *, expected_height, expected_parent_hash):
    envelope = validate_block_v2(
        block, expected_height=expected_height,
        expected_parent_hash=expected_parent_hash,
    )
    validate_state_v2(state)
    working = copy.deepcopy(state)
    for index, tx in enumerate(block["transactions"]):
        try:
            working = apply_transfer_v2(working, tx["payload"])
        except V2ValidationError as error:
            raise V2ValidationError(
                "Transaction " + str(index) + " rejected: " + str(error)
            ) from error
    return {
        "valid": True,
        "protocol_version": 2,
        "height": envelope["height"],
        "block_hash": envelope["block_hash"],
        "transaction_count": envelope["transaction_count"],
        "state": working,
        "state_root": state_root_v2(working),
        "supply_conserved": working["total_supply"] == state["total_supply"],
        "committed": False,
        "finalized": False,
    }
