"""Pure local protocol-v3 MG transfer execution (test-account namespace only)."""
import copy
import hashlib
import json
import re

from mg_chain_numeric import UINT256_MAX, NumericEncodingError, encode_uint256, parse_uint256
from mg_chain_genesis_v3 import V3GenesisError, genesis_state_root_v3

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 3
TX_DOMAIN_V3 = b"MG-CHAIN-TRANSACTION-v3\\x00"
ACCOUNT_RE = re.compile(r"^mg3-test-[a-z0-9][a-z0-9-]{0,47}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
TX_FIELDS = {"network", "chain_id", "protocol_version", "type", "payload"}
TRANSFER_FIELDS = {"sender", "recipient", "amount", "nonce"}


class V3ExecutionError(ValueError):
    """Invalid V3 transaction, state, or deterministic execution."""


def _canonical_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V3ExecutionError("Value is not canonical JSON data") from error


def _account(value):
    if not isinstance(value, str) or not ACCOUNT_RE.fullmatch(value):
        raise V3ExecutionError("Only mg3-test-* account identifiers are enabled")
    return value


def validate_state_v3(state):
    if (not isinstance(state, dict)
            or set(state) != {"network", "chain_id", "protocol_version",
                              "total_supply", "accounts"}
            or state["network"] != NETWORK or type(state["chain_id"]) is not int
            or state["chain_id"] != CHAIN_ID
            or type(state["protocol_version"]) is not int
            or state["protocol_version"] != PROTOCOL_VERSION
            or not isinstance(state["accounts"], dict)):
        raise V3ExecutionError("Malformed V3 state or wrong network/version")
    try:
        supply = parse_uint256(state["total_supply"])
        total = 0
        for account, record in state["accounts"].items():
            _account(account)
            if not isinstance(record, dict) or set(record) != {"balance", "nonce"}:
                raise V3ExecutionError("Malformed V3 account record")
            total += parse_uint256(record["balance"])
            parse_uint256(record["nonce"])
            if total > UINT256_MAX:
                raise V3ExecutionError("Account balances exceed uint256")
        if total != supply:
            raise V3ExecutionError("Total supply does not equal account balances")
    except NumericEncodingError as error:
        raise V3ExecutionError("State values must be canonical uint256 strings") from error
    return True


def build_transfer_v3(*, sender, recipient, amount, nonce):
    payload = {"sender": _account(sender), "recipient": _account(recipient),
               "amount": amount, "nonce": nonce}
    try:
        parse_uint256(amount)
        parse_uint256(nonce)
    except NumericEncodingError as error:
        raise V3ExecutionError("Amount and nonce must be canonical uint256 strings") from error
    return {"network": NETWORK, "chain_id": CHAIN_ID,
            "protocol_version": PROTOCOL_VERSION, "type": "transfer",
            "payload": payload}


def transaction_id_v3(transaction):
    if not isinstance(transaction, dict) or set(transaction) != TX_FIELDS:
        raise V3ExecutionError("Malformed V3 transaction fields")
    if (transaction["network"] != NETWORK or type(transaction["chain_id"]) is not int
            or transaction["chain_id"] != CHAIN_ID
            or type(transaction["protocol_version"]) is not int
            or transaction["protocol_version"] != PROTOCOL_VERSION
            or transaction["type"] != "transfer"):
        raise V3ExecutionError("Wrong network, chain, version, or transaction type")
    payload = transaction["payload"]
    if not isinstance(payload, dict) or set(payload) != TRANSFER_FIELDS:
        raise V3ExecutionError("Malformed V3 transfer payload")
    _account(payload["sender"])
    _account(payload["recipient"])
    try:
        amount = parse_uint256(payload["amount"])
        nonce = parse_uint256(payload["nonce"])
    except NumericEncodingError as error:
        raise V3ExecutionError("Amount and nonce must be canonical uint256 strings") from error
    if amount == 0 or nonce == 0:
        raise V3ExecutionError("Transfer amount and nonce must be positive")
    return hashlib.sha256(TX_DOMAIN_V3 + _canonical_bytes(transaction)).hexdigest()


def apply_transfer_v3(state, transaction):
    validate_state_v3(state)
    txid = transaction_id_v3(transaction)
    payload = transaction["payload"]
    sender, recipient = payload["sender"], payload["recipient"]
    amount = parse_uint256(payload["amount"])
    nonce = parse_uint256(payload["nonce"])
    if sender not in state["accounts"]:
        raise V3ExecutionError("Sender account does not exist")
    updated = copy.deepcopy(state)
    sender_record = updated["accounts"][sender]
    sender_balance = parse_uint256(sender_record["balance"])
    sender_nonce = parse_uint256(sender_record["nonce"])
    if sender_nonce == UINT256_MAX or nonce != sender_nonce + 1:
        raise V3ExecutionError("Invalid sender nonce")
    if sender_balance < amount:
        raise V3ExecutionError("Insufficient balance")
    if sender == recipient:
        sender_record["nonce"] = encode_uint256(nonce)
    else:
        recipient_record = updated["accounts"].get(
            recipient, {"balance": "0", "nonce": "0"})
        recipient_balance = parse_uint256(recipient_record["balance"])
        if recipient_balance > UINT256_MAX - amount:
            raise V3ExecutionError("Recipient balance exceeds uint256")
        sender_record["balance"] = encode_uint256(sender_balance - amount)
        sender_record["nonce"] = encode_uint256(nonce)
        recipient_record["balance"] = encode_uint256(recipient_balance + amount)
        updated["accounts"][recipient] = recipient_record
    validate_state_v3(updated)
    return {"state": updated, "transaction_id": txid,
            "supply_conserved": True, "committed": False, "finalized": False}


def execute_transfers_v3(state, transactions):
    """Apply ordered transfers atomically to a private copy; no partial result on failure."""
    validate_state_v3(state)
    if not isinstance(transactions, list) or len(transactions) > 10000:
        raise V3ExecutionError("Invalid transaction list or transaction limit exceeded")
    working = copy.deepcopy(state)
    seen = set()
    for index, transaction in enumerate(transactions):
        try:
            txid = transaction_id_v3(transaction)
            if txid in seen:
                raise V3ExecutionError("Duplicate transaction")
            seen.add(txid)
            working = apply_transfer_v3(working, transaction)["state"]
        except V3ExecutionError as error:
            raise V3ExecutionError("Transaction " + str(index) + " rejected: " + str(error)) from error
    validate_state_v3(working)
    try:
        root = genesis_state_root_v3(working)
    except V3GenesisError as error:
        raise V3ExecutionError("Unable to derive V3 state root") from error
    return {"valid": True, "state": working, "state_root": root,
            "transaction_count": len(transactions), "supply_conserved": True,
            "committed": False, "finalized": False}
