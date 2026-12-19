import base64
import hashlib
import json
import unittest

from mg_chain_crypto import NIST256p, SigningKey, util
from mg_chain_checkpoint_auth_v2 import (
    ENVELOPE_DOMAIN_V2,
    V2CheckpointAuthenticationError,
    verify_checkpoint_envelope_v2,
)


class V2CheckpointEnvelopeAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.signer = SigningKey.from_secret_exponent(17, curve=NIST256p)
        self.public_der = self.signer.get_verifying_key().to_der()
        self.key_id = hashlib.sha256(self.public_der).hexdigest()
        self.pinned_keys = {self.key_id: self.public_der}
        self.record = {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "height": 0,
            "block_hash": None,
            "sequence": 0,
            "previous_record_hash": None,
        }

    def canonical(self, value):
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")

    def envelope_bytes(self, record=None):
        body = {
            "envelope_version": 1,
            "key_id": self.key_id,
            "record": self.record if record is None else record,
        }
        payload = ENVELOPE_DOMAIN_V2 + self.canonical(body)
        signature = self.signer.sign(
            payload, hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        envelope = dict(
            body,
            signature=base64.b64encode(signature).decode("ascii"),
        )
        return self.canonical(envelope)

    def verify(self, raw, pinned=None):
        return verify_checkpoint_envelope_v2(
            raw, self.pinned_keys if pinned is None else pinned,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def test_accepts_valid_signature_and_returns_authenticated_record(self):
        result = self.verify(self.envelope_bytes())
        self.assertTrue(result["authenticated"])
        self.assertFalse(result["rollback_resistant"])
        self.assertEqual(result["record"], self.record)
        self.assertEqual(result["key_id"], self.key_id)
        self.assertEqual(len(result["record_hash"]), 64)
        self.assertEqual(len(result["envelope_hash"]), 64)

    def test_rejects_tampered_record(self):
        changed = dict(self.record, height=1, block_hash="b" * 64)
        raw = self.envelope_bytes()
        envelope = json.loads(raw)
        envelope["record"] = changed
        with self.assertRaisesRegex(
            V2CheckpointAuthenticationError, "signature verification failed"
        ):
            self.verify(self.canonical(envelope))

    def test_rejects_unknown_signer(self):
        other = SigningKey.from_secret_exponent(18, curve=NIST256p)
        other_der = other.get_verifying_key().to_der()
        other_id = hashlib.sha256(other_der).hexdigest()
        body = {
            "envelope_version": 1,
            "key_id": other_id,
            "record": self.record,
        }
        signature = other.sign(
            ENVELOPE_DOMAIN_V2 + self.canonical(body),
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        raw = self.canonical(dict(
            body, signature=base64.b64encode(signature).decode("ascii")
        ))
        with self.assertRaisesRegex(V2CheckpointAuthenticationError, "not in the pinned"):
            self.verify(raw)

    def test_rejects_wrong_pinned_key_id(self):
        with self.assertRaisesRegex(V2CheckpointAuthenticationError, "does not match"):
            self.verify(self.envelope_bytes(), {"0" * 64: self.public_der})

    def test_rejects_wrong_chain_identity(self):
        envelope = json.loads(self.envelope_bytes())
        envelope["record"]["chain_id"] = self.chain_id + 1
        # Even if signed, the record cannot cross chain identities.
        body = {
            "envelope_version": 1,
            "key_id": self.key_id,
            "record": envelope["record"],
        }
        signature = self.signer.sign(
            ENVELOPE_DOMAIN_V2 + self.canonical(body),
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        envelope["signature"] = base64.b64encode(signature).decode("ascii")
        with self.assertRaisesRegex(V2CheckpointAuthenticationError, "failed validation"):
            self.verify(self.canonical(envelope))

    def test_rejects_duplicate_outer_json_keys(self):
        raw = self.envelope_bytes().decode("ascii")
        duplicate = raw.replace(
            '"envelope_version":1',
            '"envelope_version":1,"envelope_version":1',
        )
        with self.assertRaisesRegex(V2CheckpointAuthenticationError, "duplicate key"):
            self.verify(duplicate)

    def test_rejects_noncanonical_outer_json(self):
        envelope = json.loads(self.envelope_bytes())
        raw = json.dumps(envelope, indent=2)
        with self.assertRaisesRegex(V2CheckpointAuthenticationError, "not canonical"):
            self.verify(raw)

    def test_rejects_malformed_signature_encoding(self):
        envelope = json.loads(self.envelope_bytes())
        envelope["signature"] = "%%%not-base64%%%"
        with self.assertRaises(V2CheckpointAuthenticationError):
            self.verify(self.canonical(envelope))

    def test_rejects_oversized_envelope(self):
        with self.assertRaisesRegex(V2CheckpointAuthenticationError, "size limit"):
            self.verify(b" " * 4097)


if __name__ == "__main__":
    unittest.main()
