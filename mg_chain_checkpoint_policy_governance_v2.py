"""Threshold approval verification for V2 witness-policy changes.

This module verifies approvals against an operator-pinned governance policy.
It does not establish that approvers are independent people or organizations,
authenticate the governance policy itself, or provide key custody.
"""
import base64
import hashlib
import json
import re

from mg_chain_crypto import (
    BadSignatureError, MalformedPointError, UnexpectedDER, VerifyingKey, util,
)
from mg_chain_checkpoint_witness_policy_history_v2 import (
    V2WitnessPolicyHistoryError,
    witness_policy_history_record_hash_v2,
)

GOVERNANCE_POLICY_SCHEMA_VERSION_V2 = 1
GOVERNANCE_APPROVAL_ENVELOPE_VERSION_V2 = 1
WITNESS_POLICY_UPDATE_PERMISSION_V2 = "witness_policy_update"
GOVERNANCE_APPROVAL_DOMAIN_V2 = b"MG-CHAIN-V2-WITNESS-POLICY-APPROVAL\x00"
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_APPROVAL_BYTES = 4096


class V2PolicyGovernanceError(ValueError):
    """Policy-governance configuration or approval set is invalid."""


def _canonical_json(value):
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V2PolicyGovernanceError("Governance data is not canonical JSON") from error


def _validate_governance_policy(policy, pinned_keys, *, policy_sequence):
    if type(policy_sequence) is not int or policy_sequence < 1:
        raise V2PolicyGovernanceError("Policy changes require a positive policy sequence")
    if not isinstance(policy, dict) or set(policy) != {
        "schema_version", "threshold", "approvers"
    }:
        raise V2PolicyGovernanceError("Governance policy fields are missing or unknown")
    if type(policy["schema_version"]) is not int or policy["schema_version"] != GOVERNANCE_POLICY_SCHEMA_VERSION_V2:
        raise V2PolicyGovernanceError("Unsupported governance policy version")
    approvers = policy["approvers"]
    if not isinstance(approvers, (list, tuple)) or not approvers:
        raise V2PolicyGovernanceError("Governance approvers are required")
    if not isinstance(pinned_keys, dict) or not pinned_keys:
        raise V2PolicyGovernanceError("Independently pinned governance keys are required")

    normalized = []
    seen_ids = set()
    seen_key_ids = set()
    for entry in approvers:
        if not isinstance(entry, dict) or set(entry) != {
            "approver_id", "key_id", "valid_from_policy_sequence",
            "revoked_at_policy_sequence", "permissions",
        }:
            raise V2PolicyGovernanceError("Governance approver fields are missing or unknown")
        approver_id = entry["approver_id"]
        key_id = entry["key_id"]
        valid_from = entry["valid_from_policy_sequence"]
        revoked_at = entry["revoked_at_policy_sequence"]
        permissions = entry["permissions"]
        if not isinstance(approver_id, str) or not approver_id or len(approver_id) > 128:
            raise V2PolicyGovernanceError("Malformed governance approver identity")
        if not isinstance(key_id, str) or not _HASH_RE.fullmatch(key_id):
            raise V2PolicyGovernanceError("Malformed governance key ID")
        if approver_id in seen_ids or key_id in seen_key_ids:
            raise V2PolicyGovernanceError("Duplicate governance identity or key")
        seen_ids.add(approver_id)
        seen_key_ids.add(key_id)
        if type(valid_from) is not int or valid_from < 1:
            raise V2PolicyGovernanceError("Invalid governance key activation sequence")
        if revoked_at is not None and (
            type(revoked_at) is not int or revoked_at <= valid_from
        ):
            raise V2PolicyGovernanceError("Invalid governance key revocation sequence")
        if permissions != [WITNESS_POLICY_UPDATE_PERMISSION_V2] and permissions != (WITNESS_POLICY_UPDATE_PERMISSION_V2,):
            raise V2PolicyGovernanceError("Unsupported governance permission")
        der = pinned_keys.get(key_id)
        if not isinstance(der, bytes) or not der or len(der) > 1024:
            raise V2PolicyGovernanceError("Governance key is not independently pinned")
        try:
            public_key = VerifyingKey.from_der(der)
        except (UnexpectedDER, MalformedPointError, ValueError, TypeError) as error:
            raise V2PolicyGovernanceError("Invalid pinned governance public key") from error
        if public_key.to_der() != der or hashlib.sha256(der).hexdigest() != key_id:
            raise V2PolicyGovernanceError("Pinned governance key ID mismatch")
        if valid_from <= policy_sequence and (
            revoked_at is None or policy_sequence < revoked_at
        ):
            normalized.append({
                "approver_id": approver_id,
                "key_id": key_id,
                "public_key": public_key,
            })

    threshold = policy["threshold"]
    if type(threshold) is not int or threshold < 2 or threshold > len(normalized):
        raise V2PolicyGovernanceError("Governance threshold must be at least two active approvers")
    return {item["approver_id"]: item for item in normalized}, threshold


def _verify_approval(raw, approvers, *, expected_policy_sequence,
                     expected_record_hash, expected_previous_record_hash):
    if not isinstance(raw, (bytes, str)):
        raise V2PolicyGovernanceError("Approval envelope must be bytes or text")
    try:
        encoded = raw.encode("utf-8") if isinstance(raw, str) else raw
        if not encoded or len(encoded) > _MAX_APPROVAL_BYTES:
            raise V2PolicyGovernanceError("Approval envelope is empty or too large")
        def no_duplicates(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise V2PolicyGovernanceError("Duplicate approval envelope field")
                result[key] = value
            return result
        envelope = json.loads(encoded.decode("utf-8"), object_pairs_hook=no_duplicates)
    except V2PolicyGovernanceError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as error:
        raise V2PolicyGovernanceError("Malformed approval envelope JSON") from error

    if not isinstance(envelope, dict) or set(envelope) != {
        "approval_version", "approver_id", "key_id", "policy_sequence",
        "record_hash", "previous_record_hash", "signature",
    }:
        raise V2PolicyGovernanceError("Approval envelope fields are missing or unknown")
    if type(envelope["approval_version"]) is not int or envelope["approval_version"] != 1:
        raise V2PolicyGovernanceError("Unsupported approval envelope version")
    approver_id = envelope["approver_id"]
    if not isinstance(approver_id, str) or not approver_id or len(approver_id) > 128:
        raise V2PolicyGovernanceError("Malformed governance approver identity")
    approver = approvers.get(approver_id)
    if approver is None or envelope["key_id"] != approver["key_id"]:
        raise V2PolicyGovernanceError("Approval signer is not an active pinned approver")
    if type(envelope["policy_sequence"]) is not int or envelope["policy_sequence"] != expected_policy_sequence:
        raise V2PolicyGovernanceError("Approval is for a different policy sequence")
    if envelope["record_hash"] != expected_record_hash:
        raise V2PolicyGovernanceError("Approval is for a different policy record")
    if envelope["previous_record_hash"] != expected_previous_record_hash:
        raise V2PolicyGovernanceError("Approval predecessor binding mismatch")
    signature_text = envelope["signature"]
    if not isinstance(signature_text, str) or len(signature_text) > 128:
        raise V2PolicyGovernanceError("Malformed governance approval signature")
    body = {key: envelope[key] for key in (
        "approval_version", "approver_id", "key_id", "policy_sequence",
        "record_hash", "previous_record_hash",
    )}
    if encoded != _canonical_json(dict(body, signature=signature_text)):
        raise V2PolicyGovernanceError("Approval envelope encoding is not canonical")
    try:
        signature = base64.b64decode(signature_text, validate=True)
        if not signature or len(signature) > 72:
            raise V2PolicyGovernanceError("Invalid governance signature size")
        approver["public_key"].verify(
            signature, GOVERNANCE_APPROVAL_DOMAIN_V2 + _canonical_json(body),
            sigdecode=util.sigdecode_der,
        )
    except V2PolicyGovernanceError:
        raise
    except (BadSignatureError, UnexpectedDER, MalformedPointError, ValueError, TypeError) as error:
        raise V2PolicyGovernanceError("Governance approval signature verification failed") from error
    return approver_id


def verify_witness_policy_change_approvals_v2(
    proposed_record, approvals, pinned_governance_public_keys,
    governance_policy, *, expected_chain_id, expected_genesis_hash,
):
    """Require threshold approvals bound to one exact successor policy record.

    Bootstrap policy installation is intentionally out-of-band. This verifier
    only authorizes policy_sequence >= 1 records with a predecessor hash.
    """
    try:
        record_hash = witness_policy_history_record_hash_v2(
            proposed_record, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
    except V2WitnessPolicyHistoryError as error:
        raise V2PolicyGovernanceError("Proposed policy record is invalid") from error
    sequence = proposed_record["policy_sequence"]
    previous_hash = proposed_record["previous_policy_record_hash"]
    if sequence < 1:
        raise V2PolicyGovernanceError("Policy changes require a positive policy sequence")
    if previous_hash is None:
        raise V2PolicyGovernanceError("A policy update must extend an existing policy history")
    active_approvers, threshold = _validate_governance_policy(
        governance_policy, pinned_governance_public_keys,
        policy_sequence=sequence,
    )
    if not isinstance(approvals, (list, tuple)):
        raise V2PolicyGovernanceError("Governance approvals must be a list")
    approved_ids = set()
    for raw in approvals:
        approver_id = _verify_approval(
            raw, active_approvers, expected_policy_sequence=sequence,
            expected_record_hash=record_hash,
            expected_previous_record_hash=previous_hash,
        )
        if approver_id in approved_ids:
            raise V2PolicyGovernanceError("Duplicate approval from one governance identity")
        approved_ids.add(approver_id)
    if len(approved_ids) < threshold:
        raise V2PolicyGovernanceError("Governance approval threshold was not met")
    return {
        "approvals_verified": True,
        "policy_sequence": sequence,
        "record_hash": record_hash,
        "approval_count": len(approved_ids),
        "required_threshold": threshold,
        "active_approver_count": len(active_approvers),
        "governance_policy_independently_authenticated": False,
        "approver_operator_independence_established": False,
        "rollback_resistant": False,
        "finalized": False,
    }
