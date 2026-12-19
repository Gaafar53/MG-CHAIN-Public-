"""Signed, hash-linked witness-policy history verification for MG-CHAIN V2.

The caller must pin the expected latest policy-history head outside the
history provider's rollback domain. Signatures and hash links alone cannot
detect a provider that returns an older, internally consistent history.
"""
import base64
import hashlib
import json
import re

from mg_chain_crypto import (
    BadSignatureError, MalformedPointError, VerifyingKey, UnexpectedDER, util,
)
from mg_chain_checkpoint_witness_policy_v2 import (
    V2WitnessPolicyError, validate_witness_key_policy_v2,
)

POLICY_HISTORY_SCHEMA_VERSION_V2 = 1
POLICY_HISTORY_ENVELOPE_VERSION_V2 = 1
POLICY_HISTORY_RECORD_DOMAIN_V2 = b"MG-CHAIN-WITNESS-POLICY-RECORD-v2\x00"
POLICY_HISTORY_ENVELOPE_DOMAIN_V2 = b"MG-CHAIN-WITNESS-POLICY-ENVELOPE-v2\x00"
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_ENVELOPE_BYTES = 16384


class V2WitnessPolicyHistoryError(ValueError):
    """Signed witness-policy history is invalid or does not match its trust pin."""


def _canonical_json(value):
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V2WitnessPolicyHistoryError("Policy history data is not canonical JSON") from error


def canonical_witness_policy_bytes_v2(policy, *, checkpoint_sequence):
    """Validate policy and serialize public keys as lowercase DER hex."""
    try:
        normalized, _ = validate_witness_key_policy_v2(
            policy, checkpoint_sequence=checkpoint_sequence,
        )
    except V2WitnessPolicyError as error:
        raise V2WitnessPolicyHistoryError("Witness policy validation failed") from error
    serializable = {
        "schema_version": 1,
        "keys": [
            {
                "witness_id": item["witness_id"],
                "key_id": item["key_id"],
                "public_key_der_hex": item["public_key_der"].hex(),
                "valid_from_sequence": item["valid_from_sequence"],
                "revoked_at_sequence": item["revoked_at_sequence"],
                "permissions": list(item["permissions"]),
            }
            for item in normalized
        ],
    }
    return _canonical_json(serializable)


def canonical_witness_policy_history_record_bytes_v2(record, *, expected_chain_id, expected_genesis_hash):
    required = {
        "schema_version", "chain_id", "genesis_hash", "policy_sequence",
        "effective_checkpoint_sequence", "policy_hash", "previous_policy_record_hash",
    }
    if not isinstance(record, dict) or set(record) != required:
        raise V2WitnessPolicyHistoryError("Policy history record fields are missing or unknown")
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise V2WitnessPolicyHistoryError("Unsupported policy history record version")
    if type(record["chain_id"]) is not int or record["chain_id"] != expected_chain_id:
        raise V2WitnessPolicyHistoryError("Policy history chain ID mismatch")
    if record["genesis_hash"] != expected_genesis_hash:
        raise V2WitnessPolicyHistoryError("Policy history genesis hash mismatch")
    for field in ("policy_sequence", "effective_checkpoint_sequence"):
        if type(record[field]) is not int or record[field] < 0:
            raise V2WitnessPolicyHistoryError(f"Invalid {field}")
    if not isinstance(record["policy_hash"], str) or not _HASH_RE.fullmatch(record["policy_hash"]):
        raise V2WitnessPolicyHistoryError("Malformed policy hash")
    previous = record["previous_policy_record_hash"]
    if previous is not None and (
        not isinstance(previous, str) or not _HASH_RE.fullmatch(previous)
    ):
        raise V2WitnessPolicyHistoryError("Malformed previous policy record hash")
    if record["policy_sequence"] == 0 and previous is not None:
        raise V2WitnessPolicyHistoryError("Bootstrap policy record must not have a predecessor")
    if record["policy_sequence"] > 0 and previous is None:
        raise V2WitnessPolicyHistoryError("Non-bootstrap policy record requires a predecessor")
    return _canonical_json(record)


def witness_policy_history_record_hash_v2(record, *, expected_chain_id, expected_genesis_hash):
    canonical = canonical_witness_policy_history_record_bytes_v2(
        record, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    return hashlib.sha256(POLICY_HISTORY_RECORD_DOMAIN_V2 + canonical).hexdigest()


def _pinned_authority_keys(keys):
    if not isinstance(keys, dict) or not keys:
        raise V2WitnessPolicyHistoryError("Pinned policy-authority keys are required")
    result = {}
    for key_id, der in keys.items():
        if not isinstance(key_id, str) or not _HASH_RE.fullmatch(key_id):
            raise V2WitnessPolicyHistoryError("Malformed policy-authority key ID")
        if not isinstance(der, bytes) or not der or len(der) > 1024:
            raise V2WitnessPolicyHistoryError("Malformed policy-authority public key")
        try:
            key = VerifyingKey.from_der(der)
        except (UnexpectedDER, MalformedPointError, ValueError, TypeError) as error:
            raise V2WitnessPolicyHistoryError("Invalid policy-authority public key") from error
        if key.to_der() != der or hashlib.sha256(der).hexdigest() != key_id:
            raise V2WitnessPolicyHistoryError("Policy-authority key ID mismatch")
        result[key_id] = key
    return result


def _verify_policy_envelope(raw, keys, *, expected_chain_id, expected_genesis_hash):
    if not isinstance(raw, (bytes, str)):
        raise V2WitnessPolicyHistoryError("Policy envelope must be bytes or text")
    try:
        encoded = raw.encode("utf-8") if isinstance(raw, str) else raw
        if not encoded or len(encoded) > _MAX_ENVELOPE_BYTES:
            raise V2WitnessPolicyHistoryError("Policy envelope is empty or too large")
        source = encoded.decode("utf-8")
        def no_duplicates(pairs):
            out = {}
            for key, value in pairs:
                if key in out:
                    raise V2WitnessPolicyHistoryError("Duplicate policy envelope field")
                out[key] = value
            return out
        envelope = json.loads(source, object_pairs_hook=no_duplicates)
    except V2WitnessPolicyHistoryError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as error:
        raise V2WitnessPolicyHistoryError("Malformed policy envelope JSON") from error

    if not isinstance(envelope, dict) or set(envelope) != {
        "envelope_version", "key_id", "record", "signature"
    }:
        raise V2WitnessPolicyHistoryError("Policy envelope fields are missing or unknown")
    if type(envelope["envelope_version"]) is not int or envelope["envelope_version"] != 1:
        raise V2WitnessPolicyHistoryError("Unsupported policy envelope version")
    key_id = envelope["key_id"]
    if not isinstance(key_id, str) or not _HASH_RE.fullmatch(key_id):
        raise V2WitnessPolicyHistoryError("Malformed policy signer key ID")
    key = keys.get(key_id)
    if key is None:
        raise V2WitnessPolicyHistoryError("Policy signer is not pinned")
    record = envelope["record"]
    record_bytes = canonical_witness_policy_history_record_bytes_v2(
        record, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    signature_text = envelope["signature"]
    if not isinstance(signature_text, str) or len(signature_text) > 128:
        raise V2WitnessPolicyHistoryError("Malformed policy signature")
    body = {"envelope_version": 1, "key_id": key_id, "record": record}
    if encoded != _canonical_json(dict(body, signature=signature_text)):
        raise V2WitnessPolicyHistoryError("Policy envelope encoding is not canonical")
    try:
        signature = base64.b64decode(signature_text, validate=True)
        if not signature or len(signature) > 72:
            raise V2WitnessPolicyHistoryError("Invalid policy signature size")
        key.verify(
            signature, POLICY_HISTORY_ENVELOPE_DOMAIN_V2 + _canonical_json(body),
            sigdecode=util.sigdecode_der,
        )
    except V2WitnessPolicyHistoryError:
        raise
    except (BadSignatureError, UnexpectedDER, MalformedPointError, ValueError, TypeError) as error:
        raise V2WitnessPolicyHistoryError("Policy history signature verification failed") from error
    return record, witness_policy_history_record_hash_v2(\n        record, expected_chain_id=expected_chain_id,\n        expected_genesis_hash=expected_genesis_hash,\n    )


def verify_witness_policy_history_v2(
    signed_history, trusted_policy_authority_public_keys, current_policy, *,
    expected_chain_id, expected_genesis_hash, trusted_policy_head,
):
    """Verify signed contiguous history and require an externally pinned latest head.

    trusted_policy_head must be obtained from a trust domain independent of the
    history provider. It has exactly policy_sequence and record_hash fields.
    """
    keys = _pinned_authority_keys(trusted_policy_authority_public_keys)
    if not isinstance(signed_history, (list, tuple)) or not signed_history:
        raise V2WitnessPolicyHistoryError("Signed policy history is required")
    if not isinstance(trusted_policy_head, dict) or set(trusted_policy_head) != {
        "policy_sequence", "record_hash"
    }:
        raise V2WitnessPolicyHistoryError("Trusted policy head pin is malformed")
    pin_sequence = trusted_policy_head["policy_sequence"]
    pin_hash = trusted_policy_head["record_hash"]
    if type(pin_sequence) is not int or pin_sequence < 0 or not isinstance(pin_hash, str) or not _HASH_RE.fullmatch(pin_hash):
        raise V2WitnessPolicyHistoryError("Trusted policy head pin is invalid")

    previous_hash = None
    previous_effective_sequence = -1
    last_record = None
    for expected_sequence, raw in enumerate(signed_history):
        record, record_hash = _verify_policy_envelope(
            raw, keys, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
        if record["policy_sequence"] != expected_sequence:
            raise V2WitnessPolicyHistoryError("Policy history has a sequence gap or reordering")
        if record["previous_policy_record_hash"] != previous_hash:
            raise V2WitnessPolicyHistoryError("Policy history predecessor link mismatch")
        if record["effective_checkpoint_sequence"] < previous_effective_sequence:
            raise V2WitnessPolicyHistoryError("Policy effective sequence moved backwards")
        previous_hash = record_hash
        previous_effective_sequence = record["effective_checkpoint_sequence"]
        last_record = record

    if last_record["policy_sequence"] != pin_sequence or previous_hash != pin_hash:
        raise V2WitnessPolicyHistoryError("Policy history does not match the independently pinned latest head")

    current_policy_bytes = canonical_witness_policy_bytes_v2(
        current_policy, checkpoint_sequence=last_record["effective_checkpoint_sequence"],
    )
    current_policy_hash = hashlib.sha256(current_policy_bytes).hexdigest()
    if current_policy_hash != last_record["policy_hash"]:
        raise V2WitnessPolicyHistoryError("Current policy does not match the latest signed history record")

    return {
        "history_verified": True,
        "policy_sequence": last_record["policy_sequence"],
        "effective_checkpoint_sequence": last_record["effective_checkpoint_sequence"],
        "record_hash": previous_hash,
        "policy_hash": current_policy_hash,
        "matches_external_policy_head": True,
        "policy_head_pin_independently_authenticated": False,
        "rollback_resistant": False,
        "finalized": False,
    }
