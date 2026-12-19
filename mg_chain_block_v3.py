"""Canonical V3 block envelope bound to deterministic transfer execution.

Local/test-only candidate validation. No signing, persistence, commit, or finality.
"""
import copy
import hashlib
import json
import re

from mg_chain_v3_execution import (
    V3ExecutionError, execute_transfers_v3, transaction_id_v3,
)

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 3
BLOCK_DOMAIN_V3 = b"MG-CHAIN-BLOCK-v3\x00"
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
PROPOSER_RE = re.compile(r"^mgp1-[0-9a-f]{64}$")
BLOCK_FIELDS = {
    "network", "chain_id", "protocol_version", "height", "round",
    "parent_hash", "proposer_id", "transactions", "state_root", "block_hash",
}


class V3BlockExecutionError(ValueError):
    """Invalid V3 block envelope or execution binding."""


def _canonical_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V3BlockExecutionError("Block contains non-canonical JSON data") from error


def _hash_fields(block):
    body = {key: value for key, value in block.items() if key != "block_hash"}
    return hashlib.sha256(BLOCK_DOMAIN_V3 + _canonical_bytes(body)).hexdigest()


def build_block_v3(*, parent_state, height, round_number, parent_hash,
                   proposer_id, transactions):
    if type(height) is not int or height < 1:
        raise V3BlockExecutionError("Block height must be positive")
    if type(round_number) is not int or round_number < 0:
        raise V3BlockExecutionError("Block round must be non-negative")
    if not isinstance(parent_hash, str) or not HASH_RE.fullmatch(parent_hash):
        raise V3BlockExecutionError("Invalid parent block hash")
    if not isinstance(proposer_id, str) or not PROPOSER_RE.fullmatch(proposer_id):
        raise V3BlockExecutionError("Invalid proposer identity")
    if not isinstance(transactions, list):
        raise V3BlockExecutionError("Transactions must be a list")
    try:
        execution = execute_transfers_v3(parent_state, transactions)
    except V3ExecutionError as error:
        raise V3BlockExecutionError("V3 transfer execution rejected: " + str(error)) from error
    block = {
        "network": NETWORK, "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION, "height": height,
        "round": round_number, "parent_hash": parent_hash,
        "proposer_id": proposer_id,
        "transactions": copy.deepcopy(transactions),
        "state_root": execution["state_root"],
    }
    block["block_hash"] = _hash_fields(block)
    return {"block": block, "execution": execution,
            "proposal_authorized": False, "committed": False, "finalized": False}


def validate_block_execution_v3(block, parent_state, *,
                                expected_height, expected_parent_hash):
    if not isinstance(block, dict) or set(block) != BLOCK_FIELDS:
        raise V3BlockExecutionError("Malformed V3 block fields")
    if (block["network"] != NETWORK or type(block["chain_id"]) is not int
            or block["chain_id"] != CHAIN_ID
            or type(block["protocol_version"]) is not int
            or block["protocol_version"] != PROTOCOL_VERSION):
        raise V3BlockExecutionError("Wrong V3 network, chain, or protocol")
    if (type(block["height"]) is not int or block["height"] != expected_height
            or type(expected_height) is not int or expected_height < 1):
        raise V3BlockExecutionError("Unexpected V3 block height")
    if type(block["round"]) is not int or block["round"] < 0:
        raise V3BlockExecutionError("Invalid V3 block round")
    if (not isinstance(expected_parent_hash, str)
            or not HASH_RE.fullmatch(expected_parent_hash)
            or block["parent_hash"] != expected_parent_hash):
        raise V3BlockExecutionError("Unexpected V3 parent hash")
    if not isinstance(block["proposer_id"], str) or not PROPOSER_RE.fullmatch(block["proposer_id"]):
        raise V3BlockExecutionError("Invalid V3 proposer identity")
    if not isinstance(block["transactions"], list) or len(block["transactions"]) > 10000:
        raise V3BlockExecutionError("Invalid V3 transaction list")
    seen = set()
    for transaction in block["transactions"]:
        try:
            txid = transaction_id_v3(transaction)
        except V3ExecutionError as error:
            raise V3BlockExecutionError("Invalid V3 transaction") from error
        if txid in seen:
            raise V3BlockExecutionError("Duplicate V3 transaction")
        seen.add(txid)
    if not isinstance(block["state_root"], str) or not HASH_RE.fullmatch(block["state_root"]):
        raise V3BlockExecutionError("Invalid declared V3 state root")
    if not isinstance(block["block_hash"], str) or not HASH_RE.fullmatch(block["block_hash"]):
        raise V3BlockExecutionError("Invalid V3 block hash")
    calculated_hash = _hash_fields(block)
    if calculated_hash != block["block_hash"]:
        raise V3BlockExecutionError("V3 block hash mismatch")
    try:
        execution = execute_transfers_v3(parent_state, block["transactions"])
    except V3ExecutionError as error:
        raise V3BlockExecutionError("V3 block execution rejected") from error
    if execution["state_root"] != block["state_root"]:
        raise V3BlockExecutionError("Declared V3 state root does not match execution")
    return {
        "valid": True, "height": block["height"], "round": block["round"],
        "parent_hash": block["parent_hash"], "block_hash": calculated_hash,
        "state_root": execution["state_root"], "execution": execution,
        "proposal_authorized": False, "committed": False, "finalized": False,
    }
