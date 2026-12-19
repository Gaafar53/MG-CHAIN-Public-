import hashlib
import unittest

from mg_chain_crypto import SigningKey
from mg_chain_checkpoint_witness_policy_v2 import (
    V2WitnessPolicyError,
    authorize_checkpoint_signer_v2,
    validate_witness_key_policy_v2,
)


class V2WitnessKeyAuthorizationPolicyTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.generate() for _ in range(3)]
        self.entries = []
        for index, key in enumerate(self.keys):
            der = key.get_verifying_key().to_der()
            self.entries.append({
                "witness_id": f"witness-{index}",
                "key_id": hashlib.sha256(der).hexdigest(),
                "public_key_der": der,
                "valid_from_sequence": 0,
                "revoked_at_sequence": None,
                "permissions": ["checkpoint_append"],
            })
        self.policy = {"schema_version": 1, "keys": self.entries}

    def verified(self, index=0, sequence=4):
        return {
            "authenticated": True,
            "key_id": self.entries[index]["key_id"],
            "record": {"sequence": sequence},
        }

    def test_active_pinned_key_is_authorized(self):
        result = authorize_checkpoint_signer_v2(self.verified(), self.policy)
        self.assertTrue(result["authorized"])
        self.assertEqual(result["witness_id"], "witness-0")
        self.assertEqual(result["active_witness_count"], 3)
        self.assertFalse(result["policy_authenticated"])
        self.assertFalse(result["finalized"])

    def test_key_not_yet_active_is_rejected(self):
        policy = {"schema_version": 1, "keys": [dict(self.entries[0], valid_from_sequence=5),
                    self.entries[1]]}
        with self.assertRaisesRegex(V2WitnessPolicyError, "not authorized"):
            authorize_checkpoint_signer_v2(self.verified(sequence=4), policy)

    def test_revoked_key_is_rejected_at_revocation_sequence(self):
        policy = {"schema_version": 1, "keys": [
            dict(self.entries[0], revoked_at_sequence=4), self.entries[1]
        ]}
        with self.assertRaisesRegex(V2WitnessPolicyError, "not authorized"):
            authorize_checkpoint_signer_v2(self.verified(sequence=4), policy)

    def test_two_distinct_active_witnesses_are_required(self):
        policy = {"schema_version": 1, "keys": [self.entries[0]]}
        with self.assertRaisesRegex(V2WitnessPolicyError, "two distinct"):
            validate_witness_key_policy_v2(policy, checkpoint_sequence=4)

    def test_duplicate_key_id_is_rejected(self):
        policy = {"schema_version": 1, "keys": [
            self.entries[0], dict(self.entries[1], key_id=self.entries[0]["key_id"],
                                  public_key_der=self.entries[0]["public_key_der"])
        ]}
        with self.assertRaisesRegex(V2WitnessPolicyError, "Duplicate"):
            validate_witness_key_policy_v2(policy, checkpoint_sequence=4)

    def test_key_id_mismatch_is_rejected(self):
        policy = {"schema_version": 1, "keys": [
            dict(self.entries[0], key_id="0" * 64), self.entries[1]
        ]}
        with self.assertRaisesRegex(V2WitnessPolicyError, "does not match"):
            validate_witness_key_policy_v2(policy, checkpoint_sequence=4)

    def test_unsigned_or_unverified_envelope_is_rejected(self):
        unverified = dict(self.verified(), authenticated=False)
        with self.assertRaisesRegex(V2WitnessPolicyError, "signature-verified"):
            authorize_checkpoint_signer_v2(unverified, self.policy)

    def test_boolean_sequence_is_rejected(self):
        with self.assertRaisesRegex(V2WitnessPolicyError, "sequence"):
            authorize_checkpoint_signer_v2(self.verified(sequence=True), self.policy)


if __name__ == "__main__":
    unittest.main()
