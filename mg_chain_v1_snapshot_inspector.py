"""Read-only integrity inspector for a pinned MG-CHAIN V1 state snapshot.

This module never converts balances, writes storage, or authorizes migration.
The expected anchor must be obtained and pinned independently by the caller.
"""
import re

from mg_chain_block import CHAIN_ID, MAX_SAFE_INTEGER
from mg_chain_state import StateTransitionError, state_root, validate_state

HASH_RE = re.compile(r"^[0-9a-f]{64}$")
SNAPSHOT_FIELDS = {
    "chain_id", "last_accepted_height", "last_block_hash", "state_root", "state",
}
ANCHOR_FIELDS = {
    "chain_id", "last_accepted_height", "last_block_hash", "state_root",
}


class V1SnapshotInspectionError(ValueError):
    """Raised when a V1 snapshot or its expected anchor is malformed."""


def _validate_anchor(anchor, *, label):
    if not isinstance(anchor, dict) or set(anchor) != ANCHOR_FIELDS:
        raise V1SnapshotInspectionError(label + " has malformed fields")
    if type(anchor["chain_id"]) is not int or anchor["chain_id"] != CHAIN_ID:
        raise V1SnapshotInspectionError(label + " has the wrong chain ID")
    if (type(anchor["last_accepted_height"]) is not int
            or anchor["last_accepted_height"] < 0):
        raise V1SnapshotInspectionError(label + " has an invalid height")
    for field in ("last_block_hash", "state_root"):
        if not isinstance(anchor[field], str) or not HASH_RE.fullmatch(anchor[field]):
            raise V1SnapshotInspectionError(label + " has an invalid " + field)


def inspect_v1_snapshot(snapshot, expected_anchor):
    """Check snapshot structure, V1 state root, and equality to a caller-pinned anchor.

    This is an integrity inspection only. A matching anchor does not establish
    historical unit provenance, validator approval, or migration authorization.
    """
    if not isinstance(snapshot, dict) or set(snapshot) != SNAPSHOT_FIELDS:
        raise V1SnapshotInspectionError("Snapshot has malformed fields")

    _validate_anchor(expected_anchor, label="Expected anchor")
    snapshot_anchor = {
        field: snapshot[field]
        for field in ANCHOR_FIELDS
    }
    _validate_anchor(snapshot_anchor, label="Snapshot anchor")

    if snapshot["chain_id"] != CHAIN_ID:
        raise V1SnapshotInspectionError("Snapshot belongs to another chain")
    if not isinstance(snapshot["state"], dict):
        raise V1SnapshotInspectionError("Snapshot state must be an object")

    try:
        validate_state(snapshot["state"])
        calculated_root = state_root(snapshot["state"])
    except StateTransitionError as error:
        raise V1SnapshotInspectionError("V1 state validation failed: " + str(error)) from error

    if calculated_root != snapshot["state_root"]:
        raise V1SnapshotInspectionError("Snapshot state root does not match its state")
    if snapshot_anchor != expected_anchor:
        raise V1SnapshotInspectionError("Snapshot does not match the independently pinned anchor")

    balances = [record["balance"] for record in snapshot["state"]["accounts"].values()]
    return {
        "status": "INSPECTED_ONLY_NOT_MIGRATION_AUTHORIZED",
        "chain_id": CHAIN_ID,
        "last_accepted_height": snapshot["last_accepted_height"],
        "last_block_hash": snapshot["last_block_hash"],
        "state_root": calculated_root,
        "account_count": len(balances),
        "total_supply_base_units": snapshot["state"]["total_supply"],
        "maximum_account_balance_base_units": max(balances, default=0),
        "v1_safe_integer_limit": MAX_SAFE_INTEGER,
        "unit_semantics": "V1 implementation labels balances as base units; historical provenance remains unverified",
        "anchor_matches_expected": True,
        "migration_authorized": False,
        "writes_performed": False,
        "blockers": [
            "Historical genesis and balance-unit provenance has not been independently established",
            "This inspector does not create a V2 allocation or convert any balance",
            "V2 activation and validator approval are outside this inspection",
        ],
    }
