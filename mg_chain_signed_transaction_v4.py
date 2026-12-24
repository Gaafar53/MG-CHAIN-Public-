"""Experimental signed-transfer and account-ownership rules for protocol v4.

This module is an isolated candidate. It is not wired into block execution,
consensus, genesis, or networking and does not make MG-CHAIN production-ready.
"""
import base64
import hashlib
import json
import re
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature,
)

from mg_chain_crypto import (
    BadSignatureError, MalformedPointError, NIST256p, SigningKey, UnexpectedDER,
    VerifyingKey, util,
)
from mg_chain_numeric import NumericEncodingError, parse_uint256

NETWORK = "MG-CHAIN"
CHAIN_ID = 7737005
PROTOCOL_VERSION = 4
P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)
ADDRESS_DOMAIN_V4 = b"MG-CHAIN-ACCOUNT-v4\x00"
SIGNATURE_DOMAIN_V4 = b"MG-CHAIN-SIGNED-TRANSFER-v4\x00"
TX_ID_DOMAIN_V4 = b"MG-CHAIN-TRANSACTION-ID-v4\x00"
ADDRESS_RE = re.compile(r"^mg4-[0-9a-f]{64}$")
TX_FIELDS = {
    "network", "chain_id", "protocol_version", "type", "payload",
    "public_key", "signature",
}
PAYLOAD_FIELDS = {"sender", "recipient", "amount", "nonce"}


class SignedTransactionV4Error(ValueError):
    """Malformed, unauthorized, or incorrectly signed V4 transfer."""


def _canonical_bytes(value):
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise SignedTransactionV4Error("Transaction is not canonical JSON data") from error


def derive_address_v4(public_key_der):
    """Derive a full 256-bit, domain-separated MG4 address from P-256 SPKI DER."""
    if not isinstance(public_key_der, bytes) or not public_key_der:
        raise SignedTransactionV4Error("A DER-encoded P-256 public key is required")
    try:
        VerifyingKey.from_der(public_key_der)
    except (UnexpectedDER, MalformedPointError, ValueError, TypeError) as error:
        raise SignedTransactionV4Error("Malformed P-256 public key") from error
    return "mg4-" + hashlib.sha256(ADDRESS_DOMAIN_V4 + public_key_der).hexdigest()


def _unsigned_transaction(*, public_key, payload):
    return {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "type": "transfer",
        "payload": payload,
        "public_key": public_key,
    }


def _signing_payload(unsigned_transaction):
    return SIGNATURE_DOMAIN_V4 + _canonical_bytes(unsigned_transaction)


def build_signed_transfer_v4(signing_key, *, recipient, amount, nonce):
    """Build a signed transfer; sender is derived from the signing key, never supplied."""
    if not isinstance(signing_key, SigningKey) or signing_key.curve != NIST256p:
        raise SignedTransactionV4Error("A P-256 signing key is required")
    public_key_der = signing_key.get_verifying_key().to_der()
    sender = derive_address_v4(public_key_der)
    if not isinstance(recipient, str) or not ADDRESS_RE.fullmatch(recipient):
        raise SignedTransactionV4Error("Recipient must be a canonical MG4 address")
    try:
        amount_value = parse_uint256(amount)
        nonce_value = parse_uint256(nonce)
    except NumericEncodingError as error:
        raise SignedTransactionV4Error("Amount and nonce must be canonical uint256 strings") from error
    if amount_value == 0 or nonce_value == 0:
        raise SignedTransactionV4Error("Amount and nonce must be positive")

    payload = {
        "sender": sender,
        "recipient": recipient,
        "amount": amount,
        "nonce": nonce,
    }
    encoded_public_key = base64.b64encode(public_key_der).decode("ascii")
    unsigned = _unsigned_transaction(public_key=encoded_public_key, payload=payload)
    signature = signing_key.sign(
        _signing_payload(unsigned), hashfunc=hashlib.sha256,
        sigencode=util.sigencode_der,
    )
    r, s = decode_dss_signature(signature)
    if s > P256_ORDER // 2:
        signature = encode_dss_signature(r, P256_ORDER - s)
    transaction = dict(unsigned)
    transaction["signature"] = base64.b64encode(signature).decode("ascii")
    return transaction


def verify_signed_transfer_v4(transaction):
    """Verify schema, domain, public-key ownership, and the P-256 signature."""
    if not isinstance(transaction, dict) or set(transaction) != TX_FIELDS:
        raise SignedTransactionV4Error("Malformed signed transaction fields")
    if (transaction["network"] != NETWORK
            or type(transaction["chain_id"]) is not int
            or transaction["chain_id"] != CHAIN_ID
            or type(transaction["protocol_version"]) is not int
            or transaction["protocol_version"] != PROTOCOL_VERSION
            or transaction["type"] != "transfer"):
        raise SignedTransactionV4Error("Wrong network, chain ID, protocol, or transaction type")
    payload = transaction["payload"]
    if not isinstance(payload, dict) or set(payload) != PAYLOAD_FIELDS:
        raise SignedTransactionV4Error("Malformed transfer payload")
    if (not isinstance(payload["sender"], str)
            or not ADDRESS_RE.fullmatch(payload["sender"])
            or not isinstance(payload["recipient"], str)
            or not ADDRESS_RE.fullmatch(payload["recipient"])):
        raise SignedTransactionV4Error("Invalid MG4 sender or recipient address")
    try:
        amount = parse_uint256(payload["amount"])
        nonce = parse_uint256(payload["nonce"])
    except NumericEncodingError as error:
        raise SignedTransactionV4Error("Amount and nonce must be canonical uint256 strings") from error
    if amount == 0 or nonce == 0:
        raise SignedTransactionV4Error("Amount and nonce must be positive")

    encoded_public_key = transaction["public_key"]
    encoded_signature = transaction["signature"]
    if not isinstance(encoded_public_key, str) or not isinstance(encoded_signature, str):
        raise SignedTransactionV4Error("Public key and signature must be base64 strings")
    try:
        public_key_der = base64.b64decode(encoded_public_key, validate=True)
        signature = base64.b64decode(encoded_signature, validate=True)
    except (ValueError, TypeError) as error:
        raise SignedTransactionV4Error("Malformed base64 public key or signature") from error
    if (base64.b64encode(public_key_der).decode("ascii") != encoded_public_key
            or base64.b64encode(signature).decode("ascii") != encoded_signature):
        raise SignedTransactionV4Error("Non-canonical base64 public key or signature")
    if derive_address_v4(public_key_der) != payload["sender"]:
        raise SignedTransactionV4Error("Signing key does not own the sender address")

    try:
        r, s = decode_dss_signature(signature)
    except ValueError as error:
        raise SignedTransactionV4Error("Malformed DER ECDSA signature") from error
    if not (1 <= r < P256_ORDER and 1 <= s <= P256_ORDER // 2):
        raise SignedTransactionV4Error("ECDSA signature is not canonical low-S")

    unsigned = _unsigned_transaction(
        public_key=encoded_public_key,
        payload=payload,
    )
    try:
        VerifyingKey.from_der(public_key_der).verify(
            signature, _signing_payload(unsigned), hashfunc=hashlib.sha256,
            sigdecode=util.sigdecode_der,
        )
    except (UnexpectedDER, MalformedPointError, BadSignatureError, ValueError, TypeError) as error:
        raise SignedTransactionV4Error("Invalid V4 transfer signature") from error

    tx_id = hashlib.sha256(
        TX_ID_DOMAIN_V4 + _canonical_bytes(unsigned)
    ).hexdigest()
    return {
        "valid": True,
        "address": payload["sender"],
        "transaction_id": tx_id,
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "committed": False,
        "finalized": False,
    }
