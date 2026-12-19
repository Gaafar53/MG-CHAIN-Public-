import base64
import hashlib
import json
import unittest

from mg_chain_crypto import NIST256p, SigningKey, util
from mg_chain_checkpoint_policy_governance_v2 import (
    GOVERNANCE_APPROVAL_DOMAIN_V2,
    V2PolicyGovernanceError,
    verify_witness_policy_change_approvals_v2,
)


class V2PolicyGovernanceTests(unittest.TestCase):
    def setUp(self):
        self.chain_id = 7737005
        self.genesis_hash = "b" * 64
        self.keys = [
            SigningKey.from_secret_exponent(i + 101, curve=NIST256p)
            for i in range(3)
        ]
        self.pinned = {}
        self.entries = []
        for i, signing_key in enumerate(self.keys):
            der = signing_key.get_verifying_key().to_der()
            key_id = hashlib.sha256(der).hexdigest()
            self.pinned[key_id] = der
            self.entries.append({
                "approver_id": f"governor-{i}",
                "key_id": key_id,
                "valid_from_policy_sequence": 1,
                "revoked_at_policy_sequence": None,
                "permissions": ["witness_policy_update"],
            })
        self.governance_policy = {
            "schema_version": 1,
            "threshold": 2,
            "approvers": self.entries,
        }
        self.record = {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "policy_sequence": 4,
            "effective_checkpoint_sequence": 12,
            "policy_hash": "c" * 64,
            "previous_policy_record_hash": "d" * 64,
        }

    def canonical(self, value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")

    def approval(self, index, *, record=None, sequence=None, previous=None):
        record = self.record if record is None else record
        der = self.keys[index].get_verifying_key().to_der()
        key_id = hashlib.sha256(der).hexdigest()
        body = {
            "approval_version": 1,
            "approver_id": f"governor-{index}",
            "key_id": key_id,
            "policy_sequence": record["policy_sequence"] if sequence is None else sequence,
            "record_hash": self.record_hash(record),
            "previous_record_hash": record["previous_policy_record_hash"] if previous is None else previous,
        }
        signature = self.keys[index].sign(
            GOVERNANCE_APPROVAL_DOMAIN_V2 + self.canonical(body),
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        return self.canonical(dict(
            body, signature=base64.b64encode(signature).decode("ascii")
        ))

    def record_hash(self, record):
        from mg_chain_checkpoint_witness_policy_history_v2 import witness_policy_history_record_hash_v2
        return witness_policy_history_record_hash_v2(
            record, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def verify(self, approvals, policy=None, pinned=None):
        return verify_witness_policy_change_approvals_v2(
            self.record, approvals, self.pinned if pinned is None else pinned,
            self.governance_policy if policy is None else policy,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_threshold_approval_for_exact_policy_record(self):
        result = self.verify([self.approval(0), self.approval(2)])
        self.assertTrue(result["approvals_verified"])
        self.assertEqual(result["approval_count"], 2)
        self.assertEqual(result["required_threshold"], 2)
        self.assertFalse(result["governance_policy_independently_authenticated"])
        self.assertFalse(result["approver_operator_independence_established"])
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])

    def test_below_threshold_is_rejected(self):
        with self.assertRaisesRegex(V2PolicyGovernanceError, "threshold"):
            self.verify([self.approval(0)])

    def test_duplicate_approver_is_rejected(self):
        approval = self.approval(0)
        with self.assertRaisesRegex(V2PolicyGovernanceError, "Duplicate approval"):
            self.verify([approval, approval])

    def test_approval_cannot_be_replayed_for_another_sequence(self):
        approval = self.approval(0, sequence=3)
        with self.assertRaisesRegex(V2PolicyGovernanceError, "different policy sequence"):
            self.verify([approval, self.approval(1)])

    def test_approval_cannot_be_replayed_for_another_record(self):
        approval = self.approval(0, previous="e" * 64)
        with self.assertRaisesRegex(V2PolicyGovernanceError, "predecessor binding"):
            self.verify([approval, self.approval(1)])

    def test_unknown_signer_is_rejected(self):
        approval = self.approval(0)
        changed = json.loads(approval)
        changed["approver_id"] = "unknown"
        with self.assertRaisesRegex(V2PolicyGovernanceError, "active pinned approver"):
            self.verify([self.canonical(changed), self.approval(1)])

    def test_revoked_approver_cannot_approve_at_effective_sequence(self):
        policy = dict(self.governance_policy)
        policy["approvers"] = [
            dict(self.entries[0], revoked_at_policy_sequence=4),
            self.entries[1],
            self.entries[2],
        ]
        with self.assertRaisesRegex(V2PolicyGovernanceError, "active pinned approver"):
            self.verify([self.approval(0), self.approval(1)], policy=policy)

    def test_one_key_cannot_be_registered_under_two_identities(self):
        policy = dict(self.governance_policy)
        policy["approvers"] = list(self.entries) + [
            dict(self.entries[0], approver_id="alias-governor")
        ]
        with self.assertRaisesRegex(V2PolicyGovernanceError, "Duplicate governance"):
            self.verify([self.approval(0), self.approval(1)], policy=policy)

    def test_threshold_must_be_at_least_two(self):
        policy = dict(self.governance_policy, threshold=1)
        with self.assertRaisesRegex(V2PolicyGovernanceError, "at least two"):
            self.verify([self.approval(0), self.approval(1)], policy=policy)

    def test_invalid_signature_is_rejected(self):
        changed = json.loads(self.approval(0))
        changed["signature"] = base64.b64encode(b"bad").decode("ascii")
        with self.assertRaisesRegex(V2PolicyGovernanceError, "signature verification"):
            self.verify([self.canonical(changed), self.approval(1)])

    def test_bootstrap_record_cannot_use_update_approval_path(self):
        bootstrap = dict(self.record, policy_sequence=0, previous_policy_record_hash=None)
        with self.assertRaisesRegex(V2PolicyGovernanceError, "positive policy sequence"):
            verify_witness_policy_change_approvals_v2(
                bootstrap, [], self.pinned, self.governance_policy,
                expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )

    def test_wrong_chain_is_rejected(self):
        record = dict(self.record, chain_id=self.chain_id + 1)
        with self.assertRaisesRegex(V2PolicyGovernanceError, "invalid"):
            verify_witness_policy_change_approvals_v2(
                record, [self.approval(0), self.approval(1)], self.pinned,
                self.governance_policy, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )


if __name__ == "__main__":
    unittest.main()
