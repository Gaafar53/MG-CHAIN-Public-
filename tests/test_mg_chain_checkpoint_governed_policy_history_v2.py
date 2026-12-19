import base64
import hashlib
import json
import tempfile
import unittest

from mg_chain_crypto import NIST256p, SigningKey, util
from mg_chain_checkpoint_witness_policy_history_v2 import (
    POLICY_HISTORY_ENVELOPE_DOMAIN_V2,
    canonical_witness_policy_bytes_v2,
    witness_policy_history_record_hash_v2,
)
from mg_chain_checkpoint_policy_governance_v2 import GOVERNANCE_APPROVAL_DOMAIN_V2
from mg_chain_checkpoint_governed_policy_update_v2 import (
    V2GovernedPolicyUpdateError,
    validate_governed_witness_policy_update_v2,
)
from mg_chain_checkpoint_governed_policy_sqlite_store_v2 import (
    V2GovernedPolicyStoreError,
    V2SQLiteGovernedPolicyStore,
)
from mg_chain_checkpoint_governed_policy_history_v2 import (
    V2GovernedPolicyHistoryError,
    verify_governed_witness_policy_history_v2,
)


class GovernedPolicyHistoryTests(unittest.TestCase):
    def setUp(self):
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.authority = SigningKey.from_secret_exponent(91, curve=NIST256p)
        der = self.authority.get_verifying_key().to_der()
        self.authority_key_id = hashlib.sha256(der).hexdigest()
        self.authority_keys = {self.authority_key_id: der}
        self.witness_keys = [
            SigningKey.from_secret_exponent(i + 31, curve=NIST256p)
            for i in range(2)
        ]
        entries = []
        for i, key in enumerate(self.witness_keys):
            public_der = key.get_verifying_key().to_der()
            entries.append({
                "witness_id": f"witness-{i}",
                "key_id": hashlib.sha256(public_der).hexdigest(),
                "public_key_der": public_der,
                "valid_from_sequence": 0,
                "revoked_at_sequence": None,
                "permissions": ["checkpoint_append"],
            })
        self.policy = {"schema_version": 1, "keys": entries}
        self.governors = [
            SigningKey.from_secret_exponent(i + 101, curve=NIST256p)
            for i in range(3)
        ]
        self.governance_keys = {}
        approvers = []
        for i, key in enumerate(self.governors):
            public_der = key.get_verifying_key().to_der()
            key_id = hashlib.sha256(public_der).hexdigest()
            self.governance_keys[key_id] = public_der
            approvers.append({
                "approver_id": f"governor-{i}",
                "key_id": key_id,
                "valid_from_policy_sequence": 1,
                "revoked_at_policy_sequence": None,
                "permissions": ["witness_policy_update"],
            })
        self.governance_policy = {
            "schema_version": 1, "threshold": 2, "approvers": approvers,
        }

    def canonical(self, value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")

    def record(self, sequence, previous_hash, effective):
        policy_bytes = canonical_witness_policy_bytes_v2(
            self.policy, checkpoint_sequence=effective,
        )
        return {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "policy_sequence": sequence,
            "effective_checkpoint_sequence": effective,
            "policy_hash": hashlib.sha256(policy_bytes).hexdigest(),
            "previous_policy_record_hash": previous_hash,
        }

    def envelope(self, record):
        body = {"envelope_version": 1, "key_id": self.authority_key_id,
                "record": record}
        signature = self.authority.sign(
            POLICY_HISTORY_ENVELOPE_DOMAIN_V2 + self.canonical(body),
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        raw = self.canonical(dict(
            body, signature=base64.b64encode(signature).decode("ascii")
        ))
        digest = witness_policy_history_record_hash_v2(
            record, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        return raw, digest

    def approval(self, index, record):
        der = self.governors[index].get_verifying_key().to_der()
        key_id = hashlib.sha256(der).hexdigest()
        body = {
            "approval_version": 1,
            "approver_id": f"governor-{index}",
            "key_id": key_id,
            "policy_sequence": record["policy_sequence"],
            "record_hash": witness_policy_history_record_hash_v2(
                record, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
            "previous_record_hash": record["previous_policy_record_hash"],
        }
        signature = self.governors[index].sign(
            GOVERNANCE_APPROVAL_DOMAIN_V2 + self.canonical(body),
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        return self.canonical(dict(
            body, signature=base64.b64encode(signature).decode("ascii")
        ))

    def valid(self):
        first, first_hash = self.envelope(self.record(0, None, 0))
        second_record = self.record(1, first_hash, 3)
        second, second_hash = self.envelope(second_record)
        approvals = {1: [self.approval(0, second_record),
                         self.approval(2, second_record)]}
        head = {"policy_sequence": 1, "record_hash": second_hash}
        return [first, second], head, approvals

    def verify(self, history, head, approvals, governance=None):
        return verify_governed_witness_policy_history_v2(
            history, self.authority_keys, self.policy, head, approvals,
            self.governance_keys,
            self.governance_policy if governance is None else governance,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_valid_history_requires_and_accepts_threshold_approvals(self):
        history, head, approvals = self.valid()
        result = self.verify(history, head, approvals)
        self.assertTrue(result["history_verified"])
        self.assertTrue(result["governance_approvals_verified"])
        self.assertEqual(len(result["governance_approval_results"]), 1)
        self.assertEqual(result["bootstrap_policy_approval"], "OUT_OF_BAND_TRUST_REQUIRED")
        self.assertFalse(result["governance_policy_independently_authenticated"])
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])

    def test_missing_successor_approval_fails_closed(self):
        history, head, _ = self.valid()
        with self.assertRaisesRegex(V2GovernedPolicyHistoryError, "exactly cover"):
            self.verify(history, head, {})

    def test_extra_approval_sequence_fails_closed(self):
        history, head, approvals = self.valid()
        approvals[2] = approvals[1]
        with self.assertRaisesRegex(V2GovernedPolicyHistoryError, "exactly cover"):
            self.verify(history, head, approvals)

    def test_approval_for_another_record_is_rejected(self):
        history, head, approvals = self.valid()
        changed = dict(json.loads(history[1])["record"], effective_checkpoint_sequence=4)
        approvals[1] = [self.approval(0, changed), self.approval(1, changed)]
        with self.assertRaisesRegex(V2GovernedPolicyHistoryError, "sequence 1"):
            self.verify(history, head, approvals)

    def test_below_threshold_fails_closed(self):
        history, head, approvals = self.valid()
        approvals[1] = approvals[1][:1]
        with self.assertRaisesRegex(V2GovernedPolicyHistoryError, "sequence 1"):
            self.verify(history, head, approvals)

    def test_stale_history_head_still_fails(self):
        history, head, approvals = self.valid()
        head = dict(head, record_hash="0" * 64)
        with self.assertRaisesRegex(V2GovernedPolicyHistoryError, "history verification failed"):
            self.verify(history, head, approvals)

    def test_boolean_sequence_key_is_not_accepted_as_integer_one(self):
        history, head, approvals = self.valid()
        approvals[True] = approvals.pop(1)
        with self.assertRaisesRegex(V2GovernedPolicyHistoryError, "positive integers"):
            self.verify(history, head, approvals)

    def test_bootstrap_only_history_needs_no_update_approval(self):
        first, first_hash = self.envelope(self.record(0, None, 0))
        head = {"policy_sequence": 0, "record_hash": first_hash}
        result = self.verify([first], head, {})
        self.assertTrue(result["governance_approvals_verified"])
        self.assertEqual(result["governance_approval_results"], [])


    def _valid_update_inputs(self):
        history, previous_head, prior_approvals = self.valid()
        candidate_record = self.record(2, previous_head["record_hash"], 6)
        candidate, candidate_hash = self.envelope(candidate_record)
        candidate_approvals = [
            self.approval(0, candidate_record),
            self.approval(2, candidate_record),
        ]
        return (
            history, previous_head, prior_approvals, candidate_record,
            candidate, candidate_hash, candidate_approvals,
        )

    def _validate_update(self, values, *, policy=None, head=None, candidate=None,
                         approvals=None, prior_approvals=None):
        (history, previous_head, prior, candidate_record,
         candidate_envelope, candidate_hash, candidate_approvals) = values
        return validate_governed_witness_policy_update_v2(
            history,
            previous_head if head is None else head,
            self.policy,
            candidate_envelope if candidate is None else candidate,
            self.policy if policy is None else policy,
            prior if prior_approvals is None else prior_approvals,
            candidate_approvals if approvals is None else approvals,
            self.authority_keys,
            self.governance_keys,
            self.governance_policy,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_update_gate_accepts_exact_successor_with_threshold(self):
        values = self._valid_update_inputs()
        result = self._validate_update(values)
        self.assertTrue(result["update_authorized_for_persistence"])
        self.assertTrue(result["governance_approvals_verified"])
        self.assertEqual(result["policy_sequence"], 2)
        self.assertTrue(result["persistence_required"])
        self.assertTrue(result["atomic_persistence_required"])
        self.assertFalse(result["activation_performed"])
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])

    def test_update_gate_rejects_missing_threshold_approval(self):
        values = self._valid_update_inputs()
        with self.assertRaisesRegex(V2GovernedPolicyUpdateError, "verification"):
            self._validate_update(values, approvals=values[-1][:1])

    def test_update_gate_rejects_candidate_that_skips_sequence(self):
        values = list(self._valid_update_inputs())
        record = self.record(3, values[1]["record_hash"], 6)
        candidate, _ = self.envelope(record)
        values[4] = candidate
        with self.assertRaisesRegex(V2GovernedPolicyUpdateError, "next policy sequence"):
            self._validate_update(tuple(values))

    def test_update_gate_rejects_wrong_predecessor(self):
        values = list(self._valid_update_inputs())
        record = self.record(2, "f" * 64, 6)
        candidate, _ = self.envelope(record)
        values[4] = candidate
        with self.assertRaisesRegex(V2GovernedPolicyUpdateError, "does not extend"):
            self._validate_update(tuple(values))

    def test_update_gate_rejects_proposed_policy_hash_mismatch(self):
        values = self._valid_update_inputs()
        wrong_policy = {"schema_version": 1, "keys": self.policy["keys"][:-1]}
        with self.assertRaisesRegex(V2GovernedPolicyUpdateError, "verification"):
            self._validate_update(values, policy=wrong_policy)

    def test_update_gate_rejects_untrusted_previous_head(self):
        values = self._valid_update_inputs()
        wrong_head = dict(values[1], record_hash="0" * 64)
        with self.assertRaisesRegex(V2GovernedPolicyUpdateError, "Existing governed"):
            self._validate_update(values, head=wrong_head)


    def _new_sqlite_policy_store(self, directory):
        return V2SQLiteGovernedPolicyStore(
            directory + "/governed-policy.db",
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def _initialize_sqlite_policy_store(self, store):
        history, head, approvals = self.valid()
        result = store.initialize(
            history, self.policy, head, approvals, self.authority_keys,
            self.governance_keys, self.governance_policy,
        )
        self.assertEqual(result["status"], "INITIALIZED")
        return head

    def test_sqlite_policy_store_initializes_appends_and_reopens(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self._new_sqlite_policy_store(directory)
            head = self._initialize_sqlite_policy_store(store)
            values = self._valid_update_inputs()
            result = store.append_update(
                trusted_policy_head=head,
                candidate_signed_envelope=values[4],
                proposed_policy=self.policy,
                candidate_governance_approvals=values[6],
                trusted_policy_authority_public_keys=self.authority_keys,
                pinned_governance_public_keys=self.governance_keys,
                governance_policy=self.governance_policy,
            )
            self.assertEqual(result["status"], "APPENDED")
            self.assertTrue(result["atomic_local_persistence"])
            self.assertFalse(result["rollback_resistant"])

            reopened = self._new_sqlite_policy_store(directory)
            state = reopened.read_state()
            self.assertEqual(state["record_count"], 3)
            self.assertEqual(state["current_policy"], self.policy)
            self.assertEqual(state["trusted_policy_head"]["policy_sequence"], 2)
            verified = self.verify(
                state["signed_history"], state["trusted_policy_head"],
                state["governance_approvals_by_sequence"],
            )
            self.assertTrue(verified["history_verified"])

    def test_sqlite_policy_store_rejects_invalid_approval_without_partial_write(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self._new_sqlite_policy_store(directory)
            head = self._initialize_sqlite_policy_store(store)
            values = self._valid_update_inputs()
            with self.assertRaisesRegex(V2GovernedPolicyStoreError, "rejected before persistence"):
                store.append_update(
                    trusted_policy_head=head,
                    candidate_signed_envelope=values[4],
                    proposed_policy=self.policy,
                    candidate_governance_approvals=values[6][:1],
                    trusted_policy_authority_public_keys=self.authority_keys,
                    pinned_governance_public_keys=self.governance_keys,
                    governance_policy=self.governance_policy,
                )
            state = store.read_state()
            self.assertEqual(state["record_count"], 2)
            self.assertEqual(state["trusted_policy_head"], head)

    def test_sqlite_policy_store_rejects_stale_external_head(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self._new_sqlite_policy_store(directory)
            head = self._initialize_sqlite_policy_store(store)
            values = self._valid_update_inputs()
            stale = dict(head, record_hash="0" * 64)
            with self.assertRaisesRegex(V2GovernedPolicyStoreError, "does not match"):
                store.append_update(
                    trusted_policy_head=stale,
                    candidate_signed_envelope=values[4],
                    proposed_policy=self.policy,
                    candidate_governance_approvals=values[6],
                    trusted_policy_authority_public_keys=self.authority_keys,
                    pinned_governance_public_keys=self.governance_keys,
                    governance_policy=self.governance_policy,
                )
            self.assertEqual(store.read_state()["record_count"], 2)


    def test_sqlite_policy_store_initialization_is_idempotent_for_same_verified_head(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self._new_sqlite_policy_store(directory)
            history, head, approvals = self.valid()
            first = store.initialize(
                history, self.policy, head, approvals, self.authority_keys,
                self.governance_keys, self.governance_policy,
            )
            second = store.initialize(
                history, self.policy, head, approvals, self.authority_keys,
                self.governance_keys, self.governance_policy,
            )
            self.assertEqual(first["status"], "INITIALIZED")
            self.assertEqual(second["status"], "ALREADY_INITIALIZED")
            self.assertEqual(store.read_state()["current_policy"], self.policy)



if __name__ == "__main__":
    unittest.main()
