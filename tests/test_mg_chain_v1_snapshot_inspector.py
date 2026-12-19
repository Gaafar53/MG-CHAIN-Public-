import copy
import unittest

from mg_chain_state import state_root
from mg_chain_block import CHAIN_ID
from mg_chain_v1_snapshot_inspector import (
    V1SnapshotInspectionError,
    inspect_v1_snapshot,
)


def snapshot_fixture():
    state = {
        "accounts": {
            "mg1-alice": {"balance": 100, "nonce": 0},
            "mg1-bob": {"balance": 25, "nonce": 1},
        },
        "total_supply": 125,
    }
    anchor = {
        "chain_id": CHAIN_ID,
        "last_accepted_height": 7,
        "last_block_hash": "a" * 64,
        "state_root": state_root(state),
    }
    snapshot = dict(anchor, state=state)
    return snapshot, anchor


class V1SnapshotInspectorTests(unittest.TestCase):
    def test_inspects_pinned_snapshot_without_authorizing_migration(self):
        snapshot, anchor = snapshot_fixture()
        report = inspect_v1_snapshot(snapshot, anchor)
        self.assertEqual(report["status"], "INSPECTED_ONLY_NOT_MIGRATION_AUTHORIZED")
        self.assertTrue(report["anchor_matches_expected"])
        self.assertFalse(report["migration_authorized"])
        self.assertFalse(report["writes_performed"])
        self.assertEqual(report["account_count"], 2)
        self.assertEqual(report["total_supply_base_units"], 125)

    def test_rejects_state_root_tampering(self):
        snapshot, anchor = snapshot_fixture()
        snapshot["state"]["accounts"]["mg1-alice"]["balance"] = 99
        snapshot["state"]["total_supply"] = 124
        with self.assertRaisesRegex(V1SnapshotInspectionError, "state validation|state root"):
            inspect_v1_snapshot(snapshot, anchor)

    def test_rejects_unpinned_snapshot_anchor(self):
        snapshot, anchor = snapshot_fixture()
        changed = dict(anchor, last_accepted_height=8)
        with self.assertRaisesRegex(V1SnapshotInspectionError, "pinned anchor"):
            inspect_v1_snapshot(snapshot, changed)

    def test_rejects_ambiguous_or_oversized_v1_state(self):
        snapshot, anchor = snapshot_fixture()
        snapshot["state"]["accounts"]["mg1-alice"]["balance"] = 10**18
        snapshot["state"]["total_supply"] = 10**18 + 25
        with self.assertRaises(V1SnapshotInspectionError):
            inspect_v1_snapshot(snapshot, anchor)

    def test_deterministic_report(self):
        snapshot, anchor = snapshot_fixture()
        first = inspect_v1_snapshot(snapshot, anchor)
        second = inspect_v1_snapshot(copy.deepcopy(snapshot), copy.deepcopy(anchor))
        self.assertEqual(first, second)


    def test_inspection_does_not_mutate_snapshot_or_anchor(self):
        snapshot, anchor = snapshot_fixture()
        snapshot_before = copy.deepcopy(snapshot)
        anchor_before = copy.deepcopy(anchor)
        inspect_v1_snapshot(snapshot, anchor)
        self.assertEqual(snapshot, snapshot_before)
        self.assertEqual(anchor, anchor_before)

    def test_rejects_extra_snapshot_fields(self):
        snapshot, anchor = snapshot_fixture()
        snapshot["operator_note"] = "untrusted"
        with self.assertRaisesRegex(V1SnapshotInspectionError, "malformed fields"):
            inspect_v1_snapshot(snapshot, anchor)

    def test_rejects_boolean_height_in_expected_anchor(self):
        snapshot, anchor = snapshot_fixture()
        anchor["last_accepted_height"] = True
        with self.assertRaisesRegex(V1SnapshotInspectionError, "invalid height"):
            inspect_v1_snapshot(snapshot, anchor)

    def test_rejects_noncanonical_hash_encoding(self):
        snapshot, anchor = snapshot_fixture()
        anchor["last_block_hash"] = "A" * 64
        with self.assertRaisesRegex(V1SnapshotInspectionError, "invalid last_block_hash"):
            inspect_v1_snapshot(snapshot, anchor)

    def test_rejects_wrong_chain_id(self):
        snapshot, anchor = snapshot_fixture()
        snapshot["chain_id"] = CHAIN_ID + 1
        with self.assertRaisesRegex(V1SnapshotInspectionError, "wrong chain ID"):
            inspect_v1_snapshot(snapshot, anchor)


if __name__ == "__main__":
    unittest.main()
