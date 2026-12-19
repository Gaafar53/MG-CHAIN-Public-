import base64
import hashlib
import json
import unittest

from mg_chain_crypto import NIST256p, SigningKey, util
from mg_chain_checkpoint_auth_v2 import ENVELOPE_DOMAIN_V2
from mg_chain_checkpoint_witness_policy_v2 import (
    V2WitnessPolicyError,
    authorize_checkpoint_signer_v2,
    validate_witness_key_policy_v2,
)


class V2WitnessKeyAuthorizationPolicyTests(unittest.TestCase):
    def setUp(self):
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.keys = [
            SigningKey.from_secret_exponent(i + 17, curve=NIST256p)
            for i in range(3)
        ]
        self.entries = []
        self.pinned = {}
        for index, key in enumerate(self.keys):
            der = key.get_verifying_key().to_der()
            key_id = hashlib.sha256(der).hexdigest()
            self.pinned[key_id] = der
            self.entries.append({
                "witness_id": f"witness-{index}",
                "key_id": key_id,
                "public_key_der": der,
                "valid_from_sequence": 0,
                "revoked_at_sequence": None,
                "permissions": ["checkpoint_append"],
            })
        self.policy = {"schema_version": 1, "keys": self.entries}

    def canonical(self, value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")

    def envelope(self, index=0, sequence=4):
        record = {
            "schema_version": 1, "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash, "height": sequence,
            "block_hash": "b" * 64, "sequence": sequence,
            "previous_record_hash": "c" * 64,
        }
        body = {
            "envelope_version": 1,
            "key_id": self.entries[index]["key_id"],
            "record": record,
        }
        signature = self.keys[index].sign(
            ENVELOPE_DOMAIN_V2 + self.canonical(body),
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        return self.canonical(dict(
            body, signature=base64.b64encode(signature).decode("ascii")
        ))

    def authorize(self, raw=None, policy=None, pinned=None):
        return authorize_checkpoint_signer_v2(
            self.envelope() if raw is None else raw,
            self.pinned if pinned is None else pinned,
            self.policy if policy is None else policy,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_active_pinned_key_is_authorized(self):
        result = self.authorize()
        self.assertTrue(result["authorized"])
        self.assertEqual(result["witness_id"], "witness-0")
        self.assertEqual(result["active_witness_count"], 3)
        self.assertFalse(result["policy_authenticated"])
        self.assertFalse(result["finalized"])

    def test_key_not_yet_active_is_rejected(self):
        policy = {"schema_version": 1, "keys": [
            dict(self.entries[0], valid_from_sequence=5), self.entries[1], self.entries[2]
        ]}
        with self.assertRaisesRegex(V2WitnessPolicyError, "not authorized"):
            self.authorize(policy=policy)

    def test_revoked_key_is_rejected_at_revocation_sequence(self):
        policy = {"schema_version": 1, "keys": [
            dict(self.entries[0], revoked_at_sequence=4), self.entries[1], self.entries[2]
        ]}
        with self.assertRaisesRegex(V2WitnessPolicyError, "not authorized"):
            self.authorize(policy=policy)

    def test_two_distinct_active_witnesses_are_required(self):
        with self.assertRaisesRegex(V2WitnessPolicyError, "two distinct"):
            validate_witness_key_policy_v2(
                {"schema_version": 1, "keys": [self.entries[0]]},
                checkpoint_sequence=4,
            )

    def test_duplicate_key_id_is_rejected(self):
        policy = {"schema_version": 1, "keys": [
            self.entries[0], dict(self.entries[1],
                key_id=self.entries[0]["key_id"],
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

    def test_unpinned_or_tampered_envelope_is_rejected(self):
        with self.assertRaisesRegex(V2WitnessPolicyError, "authentication failed"):
            self.authorize(pinned={})
        raw = json.loads(self.envelope())
        raw["record"]["block_hash"] = "d" * 64
        with self.assertRaisesRegex(V2WitnessPolicyError, "authentication failed"):
            self.authorize(raw=self.canonical(raw))

    def test_boolean_sequence_is_rejected(self):
        with self.assertRaisesRegex(V2WitnessPolicyError, "authentication failed"):
            self.authorize(raw=b'{"invalid":true}')


if __name__ == "__main__":
    unittest.main()
