"""Experimental V4 state execution for signed MG transfers.

This candidate is not wired into genesis manifests, block validation, consensus,
canonical persistence, recovery, or peer networking.
"""
import copy
import hashlib
import json

from mg_chain_numeric import UINT256_MAX, NumericEncodingError, encode_uint256, parse_uint256
from mg_chain_signed_transaction_v4 import (
    ADDRESS_RE, CHAIN_ID, NETWORK, PROTOCOL_VERSION,
    SignedTransactionV4Error, verify_signed_transfer_v4,
)

STATE_DOMAIN_V4 = b"MG-CHAIN-STATE-v4\x00"
STATE_FIELDS = {"network", "chain_id", "protocol_version", "total_supply", "accounts"}
ACCOUNT_FIELDS = {"balance", "nonce"}
MAX_TRANSACTIONS = 10000


class V4StateError(ValueError):
    """Invalid V4 state transition or state encoding."""


def _canonical_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V4StateError("Value is not canonical JSON data") from error


def validate_state_v4(state):
    if not isinstance(state, dict) or set(state) != STATE_FIELDS:
        raise V4StateError("Malformed V4 state fields")
    if (state["network"] != NETWORK or type(state["chain_id"]) is not int
            or state["chain_id"] != CHAIN_ID
            or type(state["protocol_version"]) is not int
            or state["protocol_version"] != PROTOCOL_VERSION):
        raise V4StateError("State network, chain ID, or protocol mismatch")
    if not isinstance(state["accounts"], dict):
        raise V4StateError("Accounts must be an object")
    try:
        supply = parse_uint256(state["total_supply"])
        total = 0
        for address, account in state["accounts"].items():
            if not isinstance(address, str) or not ADDRESS_RE.fullmatch(address):
                raise V4StateError("Invalid V4 account address")
            if not isinstance(account, dict) or set(account) != ACCOUNT_FIELDS:
                raise V4StateError("Malformed V4 account record")
            total += parse_uint256(account["balance"])
            parse_uint256(account["nonce"])
            if total > UINT256_MAX:
                raise V4StateError("Account balances exceed uint256")
        if total != supply:
            raise V4StateError("Total supply does not equal account balances")
    except NumericEncodingError as error:
        raise V4StateError("State values must be canonical uint256 strings") from error
    return True


def state_root_v4(state):
    validate_state_v4(state)
    return hashlib.sha256(STATE_DOMAIN_V4 + _canonical_bytes(state)).hexdigest()


def apply_transfer_v4(state, transaction):
    """Apply one valid signed transfer and return a new, immutable-from-caller state."""
    validate_state_v4(state)
    try:
        verified = verify_signed_transfer_v4(transaction)
    except SignedTransactionV4Error as error:
        raise V4StateError("Signed transfer verification failed") from error
    payload = transaction["payload"]
    sender, recipient = payload["sender"], payload["recipient"]
    amount, nonce = parse_uint256(payload["amount"]), parse_uint256(payload["nonce"])
    if sender not in state["accounts"]:
        raise V4StateError("Sender account does not exist in V4 state")

    updated = copy.deepcopy(state)
    sender_record = updated["accounts"][sender]
    sender_balance = parse_uint256(sender_record["balance"])
    sender_nonce = parse_uint256(sender_record["nonce"])
    if sender_nonce == UINT256_MAX or nonce != sender_nonce + 1:
        raise V4StateError("Invalid sender nonce")
    if sender_balance < amount:
        raise V4StateError("Insufficient balance")
    if sender == recipient:
        sender_record["nonce"] = encode_uint256(nonce)
    else:
        recipient_record = updated["accounts"].get(
            recipient, {"balance": "0", "nonce": "0"})
        recipient_balance = parse_uint256(recipient_record["balance"])
        if recipient_balance > UINT256_MAX - amount:
            raise V4StateError("Recipient balance exceeds uint256")
        sender_record["balance"] = encode_uint256(sender_balance - amount)
        sender_record["nonce"] = encode_uint256(nonce)
        recipient_record["balance"] = encode_uint256(recipient_balance + amount)
        updated["accounts"][recipient] = recipient_record
    validate_state_v4(updated)
    return {
        "state": updated,
        "transaction_id": verified["transaction_id"],
        "supply_conserved": True,
        "committed": False,
        "finalized": False,
    }


def execute_transactions_v4(state, transactions):
    """Execute ordered signed transfers atomically; return no partial state on failure."""
    validate_state_v4(state)
    if not isinstance(transactions, list) or len(transactions) > MAX_TRANSACTIONS:
        raise V4StateError("Invalid V4 transaction list or transaction limit exceeded")
    working = copy.deepcopy(state)
    seen = set()
    for index, transaction in enumerate(transactions):
        try:
            verified = verify_signed_transfer_v4(transaction)
            tx_id = verified["transaction_id"]
            if tx_id in seen:
                raise V4StateError("Duplicate V4 transaction")
            seen.add(tx_id)
            working = apply_transfer_v4(working, transaction)["state"]
        except (SignedTransactionV4Error, V4StateError) as error:
            raise V4StateError(
                "Transaction " + str(index) + " rejected: " + str(error)
            ) from error
    validate_state_v4(working)
    return {
        "valid": True,
        "state": working,
        "state_root": state_root_v4(working),
        "transaction_count": len(transactions),
        "supply_conserved": working["total_supply"] == state["total_supply"],
        "committed": False,
        "finalized": False,
    }
