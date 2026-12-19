"""Evidence-only, quorum-authorized V3 validator-set transition proofs.

This module verifies a proposed next validator set using signatures from the
currently trusted set. It does not persist, activate, schedule, or apply the
new set. Callers must obtain the current set from an independently trusted
operator configuration, never from the transition object itself.
"""
import base64
import hashlib
import json
import re

from mg_chain_crypto import (
    BadSignatureError, MalformedPointError, NIST256p, SigningKey,
    UnexpectedDER, VerifyingKey, util,
)
from mg_chain_consensus_votes_v3 import (
    CHAIN_ID, NETWORK, PROTOCOL_VERSION, V3VoteError,
    validator_id_v3, validator_set_hash_v3,
)

DOMAIN = b"MG-CHAIN-VALIDATOR-SET-TRANSITION-v3" + bytes((0,))
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
TRANSITION_FIELDS = {
    "network", "chain_id", "protocol_version",
    "previous_epoch", "previous_validator_set_hash",
    "next_epoch", "next_validator_set_hash", "activation_height",
    "next_validators",
}
SIGNATURE_FIELDS = {"validator_id", "signature"}


class V3ValidatorTransitionError(ValueError):
    """Invalid validator-set transition evidence."""


def _canonical_payload(transition):
    body = {key: transition[key] for key in sorted(TRANSITION_FIELDS)}
    return DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def build_validator_set_transition_v3(
    current_validator_public_keys, next_validator_public_keys, *,
    current_epoch, activation_height,
):
    """Build a deterministic unsigned transition proposal; no activation occurs."""
    try:
        previous_hash = validator_set_hash_v3(
            current_epoch, current_validator_public_keys)
        next_epoch = current_epoch + 1
        next_hash = validator_set_hash_v3(
            next_epoch, next_validator_public_keys)
    except (V3VoteError, TypeError) as error:
        raise V3ValidatorTransitionError(str(error)) from error
    if type(activation_height) is not int or activation_height < 1:
        raise V3ValidatorTransitionError("Activation height must be positive")
    next_validators = {
        identity: base64.b64encode(next_validator_public_keys[identity]).decode("ascii")
        for identity in sorted(next_validator_public_keys)
    }
    return {
        "network": NETWORK,
        "chain_id": CHAIN_ID,
        "protocol_version": PROTOCOL_VERSION,
        "previous_epoch": current_epoch,
        "previous_validator_set_hash": previous_hash,
        "next_epoch": next_epoch,
        "next_validator_set_hash": next_hash,
        "activation_height": activation_height,
        "next_validators": next_validators,
    }


def sign_validator_set_transition_v3(signing_key, transition,
                                     current_validator_public_keys):
    """Sign a proposal as a member of the currently trusted validator set."""
    if not isinstance(transition, dict) or set(transition) != TRANSITION_FIELDS:
        raise V3ValidatorTransitionError("Malformed transition fields")
    try:
        current_hash = validator_set_hash_v3(
            transition["previous_epoch"], current_validator_public_keys)
        public_der = signing_key.get_verifying_key().to_der()
        identity = validator_id_v3(public_der)
    except (AttributeError, KeyError, TypeError, V3VoteError) as error:
        raise V3ValidatorTransitionError("Invalid current set or transition signer") from error
    if transition["previous_validator_set_hash"] != current_hash:
        raise V3ValidatorTransitionError("Transition is not bound to the current validator set")
    if current_validator_public_keys.get(identity) != public_der:
        raise V3ValidatorTransitionError("Signer is not in the current validator set")
    signature = signing_key.sign(
        _canonical_payload(transition), hashfunc=hashlib.sha256,
        sigencode=util.sigencode_der)
    return {
        "validator_id": identity,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def verify_validator_set_transition_v3(
    transition, signatures, current_validator_public_keys, *,
    expected_current_epoch, expected_current_validator_set_hash,
):
    """Verify old-set quorum authorization for exactly the next epoch.

    The returned evidence is informational only. Activation and persistence
    are deliberately outside this module.
    """
    if not isinstance(transition, dict) or set(transition) != TRANSITION_FIELDS:
        raise V3ValidatorTransitionError("Malformed transition fields")
    if (transition["network"] != NETWORK
            or type(transition["chain_id"]) is not int
            or transition["chain_id"] != CHAIN_ID
            or type(transition["protocol_version"]) is not int
            or transition["protocol_version"] != PROTOCOL_VERSION):
        raise V3ValidatorTransitionError("Transition network or protocol mismatch")
    if (type(expected_current_epoch) is not int or expected_current_epoch < 0
            or type(transition["previous_epoch"]) is not int
            or transition["previous_epoch"] != expected_current_epoch
            or type(transition["next_epoch"]) is not int
            or transition["next_epoch"] != expected_current_epoch + 1):
        raise V3ValidatorTransitionError("Stale or non-sequential validator-set epoch")
    if (not isinstance(expected_current_validator_set_hash, str)
            or not HASH_RE.fullmatch(expected_current_validator_set_hash)
            or transition["previous_validator_set_hash"] != expected_current_validator_set_hash):
        raise V3ValidatorTransitionError("Previous validator-set hash mismatch")
    if type(transition["activation_height"]) is not int or transition["activation_height"] < 1:
        raise V3ValidatorTransitionError("Invalid activation height")
    try:
        current_hash = validator_set_hash_v3(
            expected_current_epoch, current_validator_public_keys)
        encoded = transition["next_validators"]
        if not isinstance(encoded, dict):
            raise V3ValidatorTransitionError("Next validator set must be a mapping")
        next_keys = {}
        for identity, value in encoded.items():
            if not isinstance(value, str) or len(value) > 2048:
                raise V3ValidatorTransitionError("Malformed next validator key")
            der = base64.b64decode(value, validate=True)
            if validator_id_v3(der) != identity:
                raise V3ValidatorTransitionError("Next validator identity/key mismatch")
            next_keys[identity] = der
        next_hash = validator_set_hash_v3(transition["next_epoch"], next_keys)
    except (V3VoteError, ValueError, TypeError) as error:
        if isinstance(error, V3ValidatorTransitionError):
            raise
        raise V3ValidatorTransitionError("Invalid validator-set configuration") from error
    if current_hash != expected_current_validator_set_hash:
        raise V3ValidatorTransitionError("Trusted current validator-set hash mismatch")
    if next_hash != transition["next_validator_set_hash"]:
        raise V3ValidatorTransitionError("Next validator-set hash mismatch")
    if not isinstance(signatures, list) or len(signatures) > len(current_validator_public_keys):
        raise V3ValidatorTransitionError("Malformed or oversized transition signature set")

    quorum = 2 * ((len(current_validator_public_keys) - 1) // 3) + 1
    seen = set()
    payload = _canonical_payload(transition)
    for item in signatures:
        if not isinstance(item, dict) or set(item) != SIGNATURE_FIELDS:
            raise V3ValidatorTransitionError("Malformed transition signature")
        identity = item["validator_id"]
        if not isinstance(identity, str) or identity in seen:
            raise V3ValidatorTransitionError("Duplicate or malformed transition signer")
        public_der = current_validator_public_keys.get(identity)
        if public_der is None:
            raise V3ValidatorTransitionError("Unknown transition signer")
        signature = item["signature"]
        if not isinstance(signature, str) or len(signature) > 128:
            raise V3ValidatorTransitionError(
                "Malformed or oversized transition signature")
        try:
            raw_signature = base64.b64decode(signature, validate=True)
            VerifyingKey.from_der(public_der).verify(
                raw_signature, payload, hashfunc=hashlib.sha256,
                sigdecode=util.sigdecode_der,
            )
        except (UnexpectedDER, MalformedPointError, ValueError, TypeError,
                BadSignatureError) as error:
            raise V3ValidatorTransitionError("Invalid transition signature") from error
        seen.add(identity)
    if len(seen) < quorum:
        raise V3ValidatorTransitionError("Insufficient previous-set transition quorum")
    return {
        "valid": True,
        "previous_epoch": expected_current_epoch,
        "previous_validator_set_hash": current_hash,
        "next_epoch": transition["next_epoch"],
        "next_validator_set_hash": next_hash,
        "activation_height": transition["activation_height"],
        "valid_signatures": len(seen),
        "quorum_required": quorum,
        "status": "VERIFIED_V3_TRANSITION_EVIDENCE_ONLY",
        "approved_for_activation": False,
        "activated": False,
        "active_validator_set_changed": False,
    }
