"""Operator-pinned witness key authorization policy for V2 checkpoints.

This validates a policy supplied by an independently trusted configuration
channel. It does not authenticate the policy document, manage private keys,
or prove that witness operators are independent.
"""
import hashlib

from mg_chain_crypto import VerifyingKey, MalformedPointError, UnexpectedDER

POLICY_SCHEMA_VERSION_V2 = 1
CHECKPOINT_APPEND_PERMISSION_V2 = "checkpoint_append"


class V2WitnessPolicyError(ValueError):
    """Witness key policy is malformed or does not authorize the signer."""


def _is_uint(value):
    return type(value) is int and value >= 0


def validate_witness_key_policy_v2(policy, *, checkpoint_sequence):
    """Validate policy shape and return active witness/key entries.

    Each entry contains witness_id, key_id, canonical P-256 DER public key,
    valid_from_sequence, optional revoked_at_sequence, and permissions.
    A revocation sequence is exclusive: the key is not valid at that sequence.
    """
    if not _is_uint(checkpoint_sequence):
        raise V2WitnessPolicyError("Checkpoint sequence must be a non-negative integer")
    if not isinstance(policy, dict) or set(policy) != {"schema_version", "keys"}:
        raise V2WitnessPolicyError("Witness policy fields are missing or unknown")
    if type(policy["schema_version"]) is not int or policy["schema_version"] != POLICY_SCHEMA_VERSION_V2:
        raise V2WitnessPolicyError("Unsupported witness policy schema version")
    entries = policy["keys"]
    if not isinstance(entries, (list, tuple)) or not entries:
        raise V2WitnessPolicyError("Witness policy must contain key entries")

    seen_key_ids = set()
    active = []
    normalized = []
    for entry in entries:
        required = {
            "witness_id", "key_id", "public_key_der", "valid_from_sequence",
            "revoked_at_sequence", "permissions",
        }
        if not isinstance(entry, dict) or set(entry) != required:
            raise V2WitnessPolicyError("Witness key entry fields are missing or unknown")
        witness_id = entry["witness_id"]
        key_id = entry["key_id"]
        der = entry["public_key_der"]
        valid_from = entry["valid_from_sequence"]
        revoked_at = entry["revoked_at_sequence"]
        permissions = entry["permissions"]
        if (not isinstance(witness_id, str) or not witness_id
                or len(witness_id) > 128):
            raise V2WitnessPolicyError("Malformed witness identity")
        if (not isinstance(key_id, str) or len(key_id) != 64
                or any(c not in "0123456789abcdef" for c in key_id)):
            raise V2WitnessPolicyError("Malformed witness key ID")
        if key_id in seen_key_ids:
            raise V2WitnessPolicyError("Duplicate witness key ID")
        seen_key_ids.add(key_id)
        if not isinstance(der, bytes) or not der or len(der) > 1024:
            raise V2WitnessPolicyError("Malformed witness public key")
        try:
            public_key = VerifyingKey.from_der(der)
        except (UnexpectedDER, MalformedPointError, ValueError, TypeError) as error:
            raise V2WitnessPolicyError("Witness key must be canonical P-256 DER") from error
        if public_key.to_der() != der or hashlib.sha256(der).hexdigest() != key_id:
            raise V2WitnessPolicyError("Witness key ID does not match canonical public key")
        if not _is_uint(valid_from):
            raise V2WitnessPolicyError("Key activation sequence is invalid")
        if revoked_at is not None and (
            not _is_uint(revoked_at) or revoked_at <= valid_from
        ):
            raise V2WitnessPolicyError("Key revocation sequence is invalid")
        if (not isinstance(permissions, (list, tuple)) or not permissions
                or any(p != CHECKPOINT_APPEND_PERMISSION_V2 for p in permissions)
                or len(set(permissions)) != len(permissions)):
            raise V2WitnessPolicyError("Unsupported or duplicate witness permission")
        item = {
            "witness_id": witness_id,
            "key_id": key_id,
            "public_key_der": der,
            "valid_from_sequence": valid_from,
            "revoked_at_sequence": revoked_at,
            "permissions": tuple(permissions),
        }
        normalized.append(item)
        if (valid_from <= checkpoint_sequence
                and (revoked_at is None or checkpoint_sequence < revoked_at)
                and CHECKPOINT_APPEND_PERMISSION_V2 in permissions):
            active.append(item)

    if len({item["witness_id"] for item in active}) < 2:
        raise V2WitnessPolicyError(
            "At least two distinct active checkpoint witnesses are required"
        )
    return tuple(normalized), tuple(active)


def authorize_checkpoint_signer_v2(
    verified_envelope, policy, *, required_permission=CHECKPOINT_APPEND_PERMISSION_V2,
):
    """Authorize a signer from an already signature-verified envelope result.

    The policy must arrive through an independently pinned/trusted configuration
    channel. This function does not verify the envelope signature itself.
    """
    if required_permission != CHECKPOINT_APPEND_PERMISSION_V2:
        raise V2WitnessPolicyError("Unsupported checkpoint authorization permission")
    if not isinstance(verified_envelope, dict) or verified_envelope.get("authenticated") is not True:
        raise V2WitnessPolicyError("A signature-verified checkpoint envelope is required")
    record = verified_envelope.get("record")
    if not isinstance(record, dict) or not _is_uint(record.get("sequence")):
        raise V2WitnessPolicyError("Verified checkpoint record sequence is missing")
    _, active = validate_witness_key_policy_v2(
        policy, checkpoint_sequence=record["sequence"],
    )
    key_id = verified_envelope.get("key_id")
    matches = [
        item for item in active
        if item["key_id"] == key_id and required_permission in item["permissions"]
    ]
    if len(matches) != 1:
        raise V2WitnessPolicyError("Checkpoint signer is not authorized by active witness policy")
    return {
        "authorized": True,
        "witness_id": matches[0]["witness_id"],
        "key_id": matches[0]["key_id"],
        "checkpoint_sequence": record["sequence"],
        "permission": required_permission,
        "active_witness_count": len({item["witness_id"] for item in active}),
        "policy_authenticated": False,
        "independent_rollback_resistance_established": False,
        "finalized": False,
    }
