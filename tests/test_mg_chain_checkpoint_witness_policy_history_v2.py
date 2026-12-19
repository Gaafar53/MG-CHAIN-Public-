import base64
import hashlib
import json
import unittest

from mg_chain_crypto import NIST256p, SigningKey, util
from mg_chain_checkpoint_witness_policy_history_v2 import (
    POLICY_HISTORY_ENVELOPE_DOMAIN_V2,
    V2WitnessPolicyHistoryError,
    canonical_witness_policy_bytes_v2,
    witness_policy_history_record_hash_v2,
    verify_witness_policy_history_v2,
)


class V2WitnessPolicyHistoryTests(unittest.TestCase):
    def setUp(self):
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.authority = SigningKey.from_secret_exponent(91, curve=NIST256p)
        der = self.authority.get_verifying_key().to_der()
        self.authority_key_id = hashlib.sha256(der).hexdigest()
        self.pinned = {self.authority_key_id: der}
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

    def canonical(self, value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")

    def make_envelope(self, sequence, effective, previous_hash, policy=None):
        policy = self.policy if policy is None else policy
        policy_bytes = canonical_witness_policy_bytes_v2(
            policy, checkpoint_sequence=effective,
        )
        record = {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "policy_sequence": sequence,
            "effective_checkpoint_sequence": effective,
            "policy_hash": hashlib.sha256(policy_bytes).hexdigest(),
            "previous_policy_record_hash": previous_hash,
        }
        body = {
            "envelope_version": 1,
            "key_id": self.authority_key_id,
            "record": record,
        }
        signature = self.authority.sign(
            POLICY_HISTORY_ENVELOPE_DOMAIN_V2 + self.canonical(body),
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        raw = self.canonical(dict(
            body, signature=base64.b64encode(signature).decode("ascii")
        ))
        record_hash = witness_policy_history_record_hash_v2(
            record, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        return raw, record_hash

    def valid_history(self):
        first, first_hash = self.make_envelope(0, 0, None)
        second, second_hash = self.make_envelope(1, 3, first_hash)
        return [first, second], {"policy_sequence": 1, "record_hash": second_hash}

    def verify(self, history, head, policy=None):
        return verify_witness_policy_history_v2(
            history, self.pinned, self.policy if policy is None else policy,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
            trusted_policy_head=head,
        )

    def test_valid_signed_history_matches_external_head(self):
        history, head = self.valid_history()
        result = self.verify(history, head)
        self.assertTrue(result["history_verified"])
        self.assertTrue(result["matches_external_policy_head"])
        self.assertFalse(result["policy_head_pin_independently_authenticated"])
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])

    def test_truncated_old_history_fails_external_head_pin(self):
        history, head = self.valid_history()
        with self.assertRaisesRegex(V2WitnessPolicyHistoryError, "pinned latest head"):
            self.verify(history[:1], head)

    def test_sequence_gap_is_rejected(self):
        history, head = self.valid_history()
        with self.assertRaisesRegex(V2WitnessPolicyHistoryError, "sequence gap"):
            self.verify([history[0], self.make_envelope(2, 3,
                witness_policy_history_record_hash_v2(
                    self.make_envelope(0, 0, None)[0] and {
                        "schema_version": 1, "chain_id": self.chain_id,
                        "genesis_hash": self.genesis_hash, "policy_sequence": 0,
                        "effective_checkpoint_sequence": 0,
                        "policy_hash": hashlib.sha256(canonical_witness_policy_bytes_v2(
                            self.policy, checkpoint_sequence=0)).hexdigest(),
                        "previous_policy_record_hash": None
                    }, expected_chain_id=self.chain_id,
                    expected_genesis_hash=self.genesis_hash,
                ))[0]], head)

    def test_tampered_signature_is_rejected(self):
        history, head = self.valid_history()
        tampered = json.loads(history[0])
        tampered["record"]["effective_checkpoint_sequence"] = 1
        with self.assertRaisesRegex(V2WitnessPolicyHistoryError, "canonical|signature"):
            self.verify([self.canonical(tampered), history[1]], head)

    def test_current_policy_must_match_latest_record(self):
        history, head = self.valid_history()
        changed = {"schema_version": 1, "keys": [
            dict(self.policy["keys"][0], revoked_at_sequence=4),
            self.policy["keys"][1],
        ]}
        with self.assertRaisesRegex(V2WitnessPolicyHistoryError, "does not match"):
            self.verify(history, head, policy=changed)

    def test_wrong_trust_head_is_rejected(self):
        history, head = self.valid_history()
        wrong = dict(head, record_hash="0" * 64)
        with self.assertRaisesRegex(V2WitnessPolicyHistoryError, "pinned latest head"):
            self.verify(history, wrong)

    def test_effective_sequence_cannot_move_backwards(self):
        first, first_hash = self.make_envelope(0, 3, None)
        second, _ = self.make_envelope(1, 2, first_hash)
        history = [first, second]
        head = {"policy_sequence": 1, "record_hash":
            witness_policy_history_record_hash_v2(
                json.loads(second)["record"], expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )}
        with self.assertRaisesRegex(V2WitnessPolicyHistoryError, "moved backwards"):
            self.verify(history, head)


if __name__ == "__main__":
    unittest.main()
