"""Offline, fail-closed planner for V2 witness reconciliation.

This module only plans from caller-supplied observations. It performs no network
I/O, authentication, witness writes, retries, or finality decisions. Callers must
authenticate every witness response before passing it here.
"""
import re


WITNESS_COUNT_V2 = 4
WITNESS_QUORUM_V2 = 3
_HEX_32 = re.compile(r"[0-9a-f]{64}")
_TARGET_FIELDS = {
    "chain_id", "genesis_hash", "sequence", "record_hash",
    "previous_record_hash",
}
_OBSERVATION_FIELDS = {
    "witness_id", "available", "sequence", "record_hash", "pending_write",
}


class V2WitnessReconciliationError(ValueError):
    """Invalid reconciliation target or witness observations."""


def _hash_or_none(value, field):
    if value is not None and (
        not isinstance(value, str) or not _HEX_32.fullmatch(value)
    ):
        raise V2WitnessReconciliationError(f"{field} must be null or 32-byte lowercase hex")
    return value


def plan_witness_reconciliation_v2(target, observations, trusted_witness_ids):
    """Return a conservative append plan for a 3-of-4 witness quorum.

    A witness is never instructed to roll back. A one-step append is planned
    only when its authenticated observed head exactly matches the target's
    previous-record hash. Ambiguous writes require a fresh authenticated read.
    """
    if not isinstance(target, dict) or set(target) != _TARGET_FIELDS:
        raise V2WitnessReconciliationError("Target has an invalid schema")
    if type(target["chain_id"]) is not int or target["chain_id"] < 0:
        raise V2WitnessReconciliationError("Target chain ID is invalid")
    if type(target["sequence"]) is not int or target["sequence"] < 0:
        raise V2WitnessReconciliationError("Target sequence is invalid")
    if _hash_or_none(target["genesis_hash"], "genesis_hash") is None:
        raise V2WitnessReconciliationError("Target genesis hash is required")
    if _hash_or_none(target["record_hash"], "record_hash") is None:
        raise V2WitnessReconciliationError("Target record hash is required")
    _hash_or_none(target["previous_record_hash"], "previous_record_hash")
    if target["sequence"] == 0 and target["previous_record_hash"] is not None:
        raise V2WitnessReconciliationError("Genesis target must not have a previous record hash")
    if target["sequence"] > 0 and target["previous_record_hash"] is None:
        raise V2WitnessReconciliationError("Non-genesis target requires a previous record hash")

    if (not isinstance(trusted_witness_ids, (list, tuple))
            or len(trusted_witness_ids) != WITNESS_COUNT_V2
            or any(not isinstance(item, str) or not item.strip() for item in trusted_witness_ids)
            or len(set(trusted_witness_ids)) != WITNESS_COUNT_V2):
        raise V2WitnessReconciliationError("Exactly four distinct trusted witness IDs are required")
    if not isinstance(observations, list) or len(observations) != WITNESS_COUNT_V2:
        raise V2WitnessReconciliationError("Exactly four witness observations are required")

    expected_ids = set(trusted_witness_ids)
    seen = set()
    confirmed = []
    appendable = []
    unavailable = []
    requery = []
    catch_up = []
    divergent = []

    for item in observations:
        if not isinstance(item, dict) or set(item) != _OBSERVATION_FIELDS:
            raise V2WitnessReconciliationError("Witness observation has an invalid schema")
        witness_id = item["witness_id"]
        if not isinstance(witness_id, str) or witness_id not in expected_ids:
            raise V2WitnessReconciliationError("Observation references an untrusted witness")
        if witness_id in seen:
            raise V2WitnessReconciliationError("Duplicate witness observation")
        seen.add(witness_id)
        if type(item["available"]) is not bool or type(item["pending_write"]) is not bool:
            raise V2WitnessReconciliationError("Observation status flags must be booleans")

        if not item["available"]:
            if item["sequence"] is not None or item["record_hash"] is not None:
                raise V2WitnessReconciliationError("Unavailable witness cannot supply a trusted head")
            unavailable.append(witness_id)
            continue

        if item["pending_write"]:
            requery.append(witness_id)
            continue

        sequence = item["sequence"]
        record_hash = _hash_or_none(item["record_hash"], "record_hash")
        if type(sequence) is not int or sequence < 0 or record_hash is None:
            raise V2WitnessReconciliationError("Available witness must provide a valid head")

        if sequence == target["sequence"] and record_hash == target["record_hash"]:
            confirmed.append(witness_id)
        elif sequence > target["sequence"]:
            divergent.append(witness_id)
        elif sequence == target["sequence"]:
            divergent.append(witness_id)
        elif sequence + 1 == target["sequence"]:
            if record_hash == target["previous_record_hash"]:
                appendable.append(witness_id)
            else:
                divergent.append(witness_id)
        else:
            catch_up.append(witness_id)

    if seen != expected_ids:
        raise V2WitnessReconciliationError("An observation for every trusted witness is required")

    can_reach_quorum = len(confirmed) + len(appendable) >= WITNESS_QUORUM_V2
    append_plan = sorted(appendable) if can_reach_quorum else []
    return {
        "plan_only": True,
        "chain_id": target["chain_id"],
        "target_sequence": target["sequence"],
        "target_record_hash": target["record_hash"],
        "required_quorum": WITNESS_QUORUM_V2,
        "witness_count": WITNESS_COUNT_V2,
        "confirmed_witness_ids": sorted(confirmed),
        "append_plan_witness_ids": append_plan,
        "unavailable_witness_ids": sorted(unavailable),
        "requery_required_witness_ids": sorted(requery),
        "catch_up_required_witness_ids": sorted(catch_up),
        "divergent_witness_ids": sorted(divergent),
        "quorum_reachable_after_planned_appends": can_reach_quorum,
        "writes_performed": False,
        "rollback_performed": False,
        "authenticated_observations": False,
        "finalized": False,
    }
