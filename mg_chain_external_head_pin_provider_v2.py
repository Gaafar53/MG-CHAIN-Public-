"""Provider contract for independently retained V2 checkpoint head pins.

This module defines orchestration only. A concrete provider must authenticate
reads, implement linearizable compare-and-advance, and retain its monotonic
state outside the checkpoint database's rollback/failure domain.
"""
import hashlib
import json
from typing import Protocol

from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError
from mg_chain_external_checkpoint_head_pin_v2 import (
    verify_checkpoint_history_against_external_head_pin_v2,
)

_PIN_FIELDS = {"chain_id", "genesis_hash", "sequence", "record_hash"}


class V2ExternalHeadPinProvider(Protocol):
    """Independent pin service contract.

    read_current_pin_authenticated returns the current authenticated pin or
    None only before explicit bootstrap.

    compare_and_advance_pin_authenticated atomically replaces the current pin
    with next_pin only when the current sequence and canonical pin hash match
    the expected values. It returns exactly True on success and False on CAS
    conflict. Authentication failures and outages raise exceptions.
    """

    def read_current_pin_authenticated(self) -> dict | None:
        ...

    def compare_and_advance_pin_authenticated(
        self, *, expected_sequence: int | None,
        expected_pin_hash: str | None, next_pin: dict,
    ) -> bool:
        ...


def _validate_pin(pin, *, expected_chain_id, expected_genesis_hash):
    if not isinstance(pin, dict) or set(pin) != _PIN_FIELDS:
        raise V2CheckpointProviderError("External head pin has an invalid schema")
    if (type(expected_chain_id) is not int
            or type(pin["chain_id"]) is not int
            or pin["chain_id"] != expected_chain_id):
        raise V2CheckpointProviderError("External head pin chain ID mismatch")
    if (not isinstance(expected_genesis_hash, str)
            or pin["genesis_hash"] != expected_genesis_hash):
        raise V2CheckpointProviderError("External head pin genesis mismatch")
    if type(pin["sequence"]) is not int or pin["sequence"] < 0:
        raise V2CheckpointProviderError("External head pin sequence is invalid")
    value = pin["record_hash"]
    if (not isinstance(value, str) or len(value) != 64
            or any(ch not in "0123456789abcdef" for ch in value)):
        raise V2CheckpointProviderError("External head pin record hash is invalid")
    return {
        "chain_id": pin["chain_id"],
        "genesis_hash": pin["genesis_hash"],
        "sequence": pin["sequence"],
        "record_hash": value,
    }


def external_head_pin_hash_v2(pin, *, expected_chain_id, expected_genesis_hash):
    """Return the canonical SHA-256 CAS identity of a validated head pin."""
    validated = _validate_pin(
        pin, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    raw = json.dumps(
        validated, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    return hashlib.sha256(b"MG-CHAIN-V2-EXTERNAL-HEAD-PIN\x00" + raw).hexdigest()


def advance_external_head_pin_v2(
    pin_provider, next_pin, *,
    expected_chain_id, expected_genesis_hash,
):
    """Advance an independent pin by exactly one sequence using provider CAS.

    A pin update happens after the corresponding checkpoint provider append.
    If this operation conflicts or its result is ambiguous, callers must stop
    and reconcile both providers; they must not infer success from local state.
    """
    if pin_provider is None:
        raise V2CheckpointProviderError("Independent external head pin provider is required")
    candidate = _validate_pin(
        next_pin, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    try:
        current = pin_provider.read_current_pin_authenticated()
    except Exception as error:
        raise V2CheckpointProviderError(
            "Could not authenticate/read independent external head pin"
        ) from error

    if current is None:
        if candidate["sequence"] != 0:
            raise V2CheckpointProviderError(
                "Uninitialized head pin provider accepts bootstrap sequence zero only"
            )
        expected_sequence = None
        expected_hash = None
    else:
        current = _validate_pin(
            current, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
        if candidate == current:
            return {
                "status": "ALREADY_CURRENT",
                "sequence": current["sequence"],
                "pin_hash": external_head_pin_hash_v2(
                    current, expected_chain_id=expected_chain_id,
                    expected_genesis_hash=expected_genesis_hash,
                ),
                "rollback_resistant": False,
                "finalized": False,
            }
        if candidate["sequence"] != current["sequence"] + 1:
            raise V2CheckpointProviderError(
                "External head pin must advance by exactly one sequence"
            )
        expected_sequence = current["sequence"]
        expected_hash = external_head_pin_hash_v2(
            current, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )

    try:
        appended = pin_provider.compare_and_advance_pin_authenticated(
            expected_sequence=expected_sequence,
            expected_pin_hash=expected_hash,
            next_pin=candidate,
        )
    except Exception as error:
        raise V2CheckpointProviderError(
            "External head pin compare-and-advance outcome is ambiguous; reconcile provider state"
        ) from error
    if appended is False:
        raise V2CheckpointProviderError(
            "External head pin compare-and-advance conflict; explicit reconciliation is required"
        )
    if appended is not True:
        raise V2CheckpointProviderError(
            "External head pin provider returned an invalid CAS result"
        )

    try:
        observed = pin_provider.read_current_pin_authenticated()
    except Exception as error:
        raise V2CheckpointProviderError(
            "Head pin append may have succeeded but authenticated read-back failed"
        ) from error
    if observed is None or _validate_pin(
        observed, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    ) != candidate:
        raise V2CheckpointProviderError(
            "Head pin append read-back does not match the proposed pin"
        )
    return {
        "status": "ADVANCED",
        "sequence": candidate["sequence"],
        "pin_hash": external_head_pin_hash_v2(
            candidate, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        ),
        "rollback_resistant": False,
        "finalized": False,
    }


def verify_checkpoint_history_against_pin_provider_v2(
    checkpoint_provider, pin_provider, *,
    expected_chain_id, expected_genesis_hash,
):
    """Read the independently authenticated pin, then verify full checkpoint history."""
    if pin_provider is None:
        raise V2CheckpointProviderError("Independent external head pin provider is required")
    try:
        pin = pin_provider.read_current_pin_authenticated()
    except Exception as error:
        raise V2CheckpointProviderError(
            "Could not authenticate/read independent external head pin"
        ) from error
    if pin is None:
        raise V2CheckpointProviderError(
            "Independent external head pin provider is not bootstrapped"
        )
    validated = _validate_pin(
        pin, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    result = verify_checkpoint_history_against_external_head_pin_v2(
        checkpoint_provider,
        validated,
        expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    return {
        **result,
        "pin_provider_authenticated_read": True,
        "pin_provider_independence_established": False,
        "rollback_resistant": False,
        "finalized": False,
    }
