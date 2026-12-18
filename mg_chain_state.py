"""Pure MG Coin transfer state-transition prototype.

Balances are integer base units. This module does not persist state, sign
transactions, charge fees, mint/burn supply, or implement consensus.
"""
import copy
import hashlib
import json
import re

from mg_chain_block import (
    BlockValidationError,
    MAX_SAFE_INTEGER,
    transaction_id,
    validate_block_envelope,
)

ACCOUNT_RE = re.compile(r"^mg1-[a-z0-9][a-z0-9-]{2,59}$")
STATE_FIELDS = {"accounts", "total_supply"}
ACCOUNT_FIELDS = {"balance", "nonce"}
TRANSFER_FIELDS = {"sender", "recipient", "amount", "nonce"}


class StateTransitionError(ValueError):
    """Raised when a proposed transaction cannot change the state."""


def _canonical_bytes(value):
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise StateTransitionError("State is not canonical JSON data") from error


def _valid_account(address):
    return isinstance(address, str) and bool(ACCOUNT_RE.fullmatch(address))


def validate_state(state):
    if not isinstance(state, dict) or set(state) != STATE_FIELDS:
        raise StateTransitionError("Malformed state fields")
    accounts = state["accounts"]
    supply = state["total_supply"]
    if not isinstance(accounts, dict):
        raise StateTransitionError("Accounts must be an object")
    if type(supply) is not int or not 0 <= supply <= MAX_SAFE_INTEGER:
        raise StateTransitionError("Invalid total supply")
    total = 0
    for address, account in accounts.items():
        if not _valid_account(address):
            raise StateTransitionError("Invalid account address")
        if not isinstance(account, dict) or set(account) != ACCOUNT_FIELDS:
            raise StateTransitionError("Malformed account record")
        balance, nonce = account["balance"], account["nonce"]
        if type(balance) is not int or not 0 <= balance <= MAX_SAFE_INTEGER:
            raise StateTransitionError("Invalid account balance")
        if type(nonce) is not int or not 0 <= nonce <= MAX_SAFE_INTEGER:
            raise StateTransitionError("Invalid account nonce")
        total += balance
        if total > MAX_SAFE_INTEGER:
            raise StateTransitionError("Account balances exceed safe integer range")
    if total != supply:
        raise StateTransitionError("Total supply does not equal sum of balances")
    return True


def state_root(state):
    validate_state(state)
    return hashlib.sha256(
        b"MG-CHAIN-STATE-v1\x00" + _canonical_bytes(state)
    ).hexdigest()


def apply_transfer(state, payload):
    """Return a new state after one valid transfer; input state is never mutated."""
    validate_state(state)
    if not isinstance(payload, dict) or set(payload) != TRANSFER_FIELDS:
        raise StateTransitionError("Malformed transfer payload")
    sender, recipient = payload["sender"], payload["recipient"]
    amount, nonce = payload["amount"], payload["nonce"]
    if not _valid_account(sender) or not _valid_account(recipient):
        raise StateTransitionError("Invalid sender or recipient account")
    if type(amount) is not int or not 1 <= amount <= MAX_SAFE_INTEGER:
        raise StateTransitionError("Transfer amount must be a positive integer base-unit value")
    if type(nonce) is not int or not 1 <= nonce <= MAX_SAFE_INTEGER:
        raise StateTransitionError("Transaction nonce must be a positive integer")
    if sender not in state["accounts"]:
        raise StateTransitionError("Sender account does not exist")

    new_state = copy.deepcopy(state)
    sender_record = new_state["accounts"][sender]
    if nonce != sender_record["nonce"] + 1:
        raise StateTransitionError("Invalid sender nonce")
    if sender_record["balance"] < amount:
        raise StateTransitionError("Insufficient balance")

    sender_record["balance"] -= amount
    sender_record["nonce"] = nonce
    if recipient not in new_state["accounts"]:
        new_state["accounts"][recipient] = {"balance": 0, "nonce": 0}
    new_state["accounts"][recipient]["balance"] += amount
    if new_state["accounts"][recipient]["balance"] > MAX_SAFE_INTEGER:
        raise StateTransitionError("Recipient balance exceeds safe integer range")

    validate_state(new_state)
    return new_state


def execute_block(block, state, *, expected_height, expected_parent_hash):
    """Validate an envelope and execute transfers in order without committing."""
    try:
        envelope = validate_block_envelope(
            block,
            expected_height=expected_height,
            expected_parent_hash=expected_parent_hash,
        )
    except BlockValidationError as error:
        raise StateTransitionError("Block envelope validation failed") from error

    validate_state(state)
    working = copy.deepcopy(state)
    for index, tx in enumerate(block["transactions"]):
        if tx["type"] != "transfer":
            raise StateTransitionError("Unsupported transaction type")
        try:
            working = apply_transfer(working, tx["payload"])
        except StateTransitionError as error:
            raise StateTransitionError(
                "Transaction " + str(index) + " rejected: " + str(error)
            ) from error

    return {
        "valid": True,
        "height": envelope["height"],
        "block_hash": envelope["block_hash"],
        "transaction_count": envelope["transaction_count"],
        "state": working,
        "state_root": state_root(working),
        "supply_conserved": working["total_supply"] == state["total_supply"],
        "committed": False,
        "finalized": False,
        "persisted": False,
    }
