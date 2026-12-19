import base64
import hashlib
import json
import unittest

from mg_chain_crypto import NIST256p, SigningKey, util
from mg_chain_checkpoint_auth_v2 import ENVELOPE_DOMAIN_V2
from mg_chain_checkpoint_record_v2 import (
    canonical_checkpoint_record_bytes_v2,
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
)
from mg_chain_checkpoint_authenticated_adapter_v2 import (
    V2AuthenticatedCheckpointProviderAdapter,
)
from mg_chain_checkpoint_provider_v2 import (
    V2CheckpointProviderError,
    advance_checkpoint_v2,
)


class SignedEnvelopeBackend:
    """Test backend only; no durable history or rollback resistance."""

    def __init__(self, signer, key_id, chain_id, genesis_hash):
        self.signer = signer
        self.key_id = key_id
        self.chain_id = chain_id
        self.genesis_hash = genesis_hash
        self.current = None
        self.force_mismatch = False
        self.force_conflict = False
        self.fail_read = False
        self.raise_after_append = False
        self.history_override = None
        self.history_response = None

    @staticmethod
    def canonical(value):
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")

    def sign_record(self, record):
        body = {
            "envelope_version": 1,
            "key_id": self.key_id,
            "record": record,
        }
        signature = self.signer.sign(
            ENVELOPE_DOMAIN_V2 + self.canonical(body),
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        return self.canonical(dict(
            body, signature=base64.b64encode(signature).decode("ascii")
        ))

    def read_history_signed(self):
        if self.fail_read:
            raise OSError('simulated history outage')
        if self.history_response is not None:
            return self.history_response
        if self.history_override is not None:
            return list(self.history_override)
        return [] if self.current is None else [self.current]

    def read_current_signed(self):
        if self.fail_read:
            raise OSError('simulated provider outage')
        return self.current

    def compare_and_append_signed(
        self, *, expected_sequence, expected_record_hash, next_record_bytes,
    ):
        if self.force_conflict:
            return None
        proposed = parse_checkpoint_record_json_v2(
            next_record_bytes, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        if self.current is None:
            matches = expected_sequence is None and expected_record_hash is None
        else:
            from mg_chain_checkpoint_auth_v2 import verify_checkpoint_envelope_v2
            current = verify_checkpoint_envelope_v2(
                self.current, {self.key_id: self.signer.get_verifying_key().to_der()},
                expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )["record"]
            matches = (
                expected_sequence == current["sequence"]
                and expected_record_hash == checkpoint_record_hash_v2(
                    current, expected_chain_id=self.chain_id,
                    expected_genesis_hash=self.genesis_hash,
                )
            )
        if not matches:
            return None
        signed_record = dict(proposed)
        if self.force_mismatch:
            signed_record["height"] += 1
            signed_record["block_hash"] = "f" * 64
        envelope = self.sign_record(signed_record)
        self.current = envelope
        if self.raise_after_append:
            raise OSError('simulated lost append response')
        return envelope


class V2AuthenticatedCheckpointAdapterTests(unittest.TestCase):
    def setUp(self):
        self.chain_id = 7737005
        self.genesis_hash = "a" * 64
        self.signer = SigningKey.from_secret_exponent(23, curve=NIST256p)
        self.public_der = self.signer.get_verifying_key().to_der()
        self.key_id = hashlib.sha256(self.public_der).hexdigest()
        self.backend = SignedEnvelopeBackend(
            self.signer, self.key_id, self.chain_id, self.genesis_hash,
        )
        self.adapter = V2AuthenticatedCheckpointProviderAdapter(
            self.backend, {self.key_id: self.public_der},
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        self.bootstrap = {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "height": 0,
            "block_hash": None,
            "sequence": 0,
            "previous_record_hash": None,
        }

    def next_record(self):
        return {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "height": 1,
            "block_hash": "b" * 64,
            "sequence": 1,
            "previous_record_hash": checkpoint_record_hash_v2(
                self.bootstrap, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        }

    def test_history_returns_verified_full_sequence(self):
        first = self.backend.sign_record(self.bootstrap)
        second_record = self.next_record()
        second = self.backend.sign_record(second_record)
        self.backend.history_override = [first, second]
        self.backend.current = second
        history = self.adapter.read_history_authenticated()
        self.assertEqual(len(history), 2)
        self.assertEqual(
            parse_checkpoint_record_json_v2(
                history[1], expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
            second_record,
        )

    def test_history_rejects_sequence_gap(self):
        first = self.backend.sign_record(self.bootstrap)
        skipped = dict(self.next_record(), sequence=2)
        self.backend.history_override = [first, self.backend.sign_record(skipped)]
        self.backend.current = self.backend.history_override[-1]
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "sequence gap or reordering"
        ):
            self.adapter.read_history_authenticated()

    def test_history_rejects_broken_predecessor_link(self):
        first = self.backend.sign_record(self.bootstrap)
        broken = dict(self.next_record(), previous_record_hash="d" * 64)
        self.backend.history_override = [first, self.backend.sign_record(broken)]
        self.backend.current = self.backend.history_override[-1]
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "broken predecessor link"
        ):
            self.adapter.read_history_authenticated()

    def test_history_rejects_stale_snapshot(self):
        first = self.backend.sign_record(self.bootstrap)
        self.backend.history_override = [first]
        self.backend.current = self.backend.sign_record(self.next_record())
        with self.assertRaisesRegex(V2CheckpointProviderError, "stale"):
            self.adapter.read_history_authenticated()

    def test_history_requires_backend_history_capability(self):
        self.adapter._backend = object()
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "does not provide authenticated checkpoint history"
        ):
            self.adapter.read_history_authenticated()

    def test_history_rejects_non_sequence_response(self):
        self.backend.history_response = {"unexpected": "object"}
        with self.assertRaisesRegex(V2CheckpointProviderError, "malformed history"):
            self.adapter.read_history_authenticated()

    def test_history_rejects_tampered_envelope(self):
        tampered = json.loads(self.backend.sign_record(self.bootstrap))
        tampered["signature"] = base64.b64encode(b"invalid").decode("ascii")
        self.backend.history_override = [self.backend.canonical(tampered)]
        self.backend.current = self.backend.history_override[0]
        with self.assertRaises(ValueError):
            self.adapter.read_history_authenticated()

    def test_history_rejects_empty_snapshot_when_tip_exists(self):
        self.backend.history_override = []
        self.backend.current = self.backend.sign_record(self.bootstrap)
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "history is empty but provider tip is initialized"
        ):
            self.adapter.read_history_authenticated()

    def test_history_rejects_snapshot_when_tip_disappears(self):
        self.backend.history_override = [self.backend.sign_record(self.bootstrap)]
        self.backend.current = None
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "history exists but provider tip is empty"
        ):
            self.adapter.read_history_authenticated()

    def test_history_backend_outage_fails_closed(self):
        self.backend.fail_read = True
        with self.assertRaisesRegex(V2CheckpointProviderError, "history read failed"):
            self.adapter.read_history_authenticated()

    def test_empty_backend_returns_none(self):
        self.assertIsNone(self.adapter.read_current_authenticated())

    def test_read_returns_only_verified_canonical_record(self):
        self.backend.current = self.backend.sign_record(self.bootstrap)
        raw = self.adapter.read_current_authenticated()
        self.assertEqual(
            parse_checkpoint_record_json_v2(
                raw, expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
            self.bootstrap,
        )

    def test_read_rejects_tampered_signature(self):
        envelope = json.loads(self.backend.sign_record(self.bootstrap))
        wrong_signature = self.signer.sign(
            b"wrong checkpoint payload",
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        envelope["signature"] = base64.b64encode(wrong_signature).decode("ascii")
        self.backend.current = self.backend.canonical(envelope)
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            self.adapter.read_current_authenticated()

    def test_read_rejects_unknown_signer(self):
        other = SigningKey.from_secret_exponent(24, curve=NIST256p)
        other_id = hashlib.sha256(other.get_verifying_key().to_der()).hexdigest()
        other_backend = SignedEnvelopeBackend(
            other, other_id, self.chain_id, self.genesis_hash,
        )
        other_backend.current = other_backend.sign_record(self.bootstrap)
        self.backend.current = other_backend.current
        with self.assertRaisesRegex(ValueError, "not in the pinned"):
            self.adapter.read_current_authenticated()

    def test_advance_writes_and_reverifies_signed_envelope(self):
        result = advance_checkpoint_v2(
            self.adapter, self.bootstrap,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        self.assertTrue(result["provider_append_confirmed"])
        self.assertEqual(
            parse_checkpoint_record_json_v2(
                self.adapter.read_current_authenticated(),
                expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
            self.bootstrap,
        )

    def test_successor_advance_is_authenticated(self):
        self.backend.current = self.backend.sign_record(self.bootstrap)
        result = advance_checkpoint_v2(
            self.adapter, self.next_record(),
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        self.assertEqual(result["height"], 1)
        self.assertEqual(result["sequence"], 1)

    def test_cas_conflict_is_reported_without_retry(self):
        self.backend.force_conflict = True
        from mg_chain_checkpoint_provider_v2 import V2CheckpointConflict
        with self.assertRaises(V2CheckpointConflict):
            advance_checkpoint_v2(
                self.adapter, self.bootstrap,
                expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )

    def test_backend_must_sign_exact_proposed_record(self):
        self.backend.force_mismatch = True
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "different from the proposed"
        ):
            advance_checkpoint_v2(
                self.adapter, self.bootstrap,
                expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )


    def test_reconcile_reports_already_appended_after_lost_response(self):
        self.backend.current = self.backend.sign_record(self.bootstrap)
        candidate = self.next_record()
        self.backend.current = self.backend.sign_record(candidate)
        self.assertEqual(
            self.adapter.reconcile_append_outcome(
                expected_sequence=0,
                expected_record_hash=checkpoint_record_hash_v2(
                    self.bootstrap, expected_chain_id=self.chain_id,
                    expected_genesis_hash=self.genesis_hash,
                ),
                next_record_bytes=self.backend.canonical(candidate),
            ),
            self.adapter.ALREADY_APPENDED,
        )

    def test_reconcile_reports_not_appended_when_previous_tip_remains(self):
        self.backend.current = self.backend.sign_record(self.bootstrap)
        candidate = self.next_record()
        self.assertEqual(
            self.adapter.reconcile_append_outcome(
                expected_sequence=0,
                expected_record_hash=checkpoint_record_hash_v2(
                    self.bootstrap, expected_chain_id=self.chain_id,
                    expected_genesis_hash=self.genesis_hash,
                ),
                next_record_bytes=self.backend.canonical(candidate),
            ),
            self.adapter.NOT_APPENDED,
        )

    def test_reconcile_reports_conflict_for_different_advanced_tip(self):
        other = dict(self.next_record(), block_hash="c" * 64)
        self.backend.current = self.backend.sign_record(other)
        self.assertEqual(
            self.adapter.reconcile_append_outcome(
                expected_sequence=0,
                expected_record_hash=checkpoint_record_hash_v2(
                    self.bootstrap, expected_chain_id=self.chain_id,
                    expected_genesis_hash=self.genesis_hash,
                ),
                next_record_bytes=self.backend.canonical(self.next_record()),
            ),
            self.adapter.CONFLICT,
        )

    def test_reconcile_bootstrap_empty_provider_is_not_appended(self):
        self.assertEqual(
            self.adapter.reconcile_append_outcome(
                expected_sequence=None, expected_record_hash=None,
                next_record_bytes=self.backend.canonical(self.bootstrap),
            ),
            self.adapter.NOT_APPENDED,
        )

    def test_reconcile_provider_outage_fails_closed(self):
        self.backend.fail_read = True
        with self.assertRaisesRegex(V2CheckpointProviderError, "during reconciliation"):
            self.adapter.reconcile_append_outcome(
                expected_sequence=None, expected_record_hash=None,
                next_record_bytes=self.backend.canonical(self.bootstrap),
            )

    def test_reconcile_rejects_invalid_signed_tip(self):
        self.backend.current = self.backend.canonical({
            "envelope_version": 1, "key_id": self.key_id,
            "record": self.bootstrap, "signature": "invalid",
        })
        with self.assertRaises(ValueError):
            self.adapter.reconcile_append_outcome(
                expected_sequence=None, expected_record_hash=None,
                next_record_bytes=self.backend.canonical(self.bootstrap),
            )


    def test_lost_append_response_is_reconciled_without_retry(self):
        self.backend.current = self.backend.sign_record(self.bootstrap)
        candidate = self.next_record()
        expected_hash = checkpoint_record_hash_v2(
            self.bootstrap, expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        self.backend.raise_after_append = True
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "reconcile its state"
        ):
            advance_checkpoint_v2(
                self.adapter, candidate,
                expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )

        self.backend.raise_after_append = False
        outcome = self.adapter.reconcile_append_outcome(
            expected_sequence=0,
            expected_record_hash=expected_hash,
            next_record_bytes=self.backend.canonical(candidate),
        )
        self.assertEqual(outcome, self.adapter.ALREADY_APPENDED)
        current = parse_checkpoint_record_json_v2(
            self.adapter.read_current_authenticated(),
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        self.assertEqual(current, candidate)


if __name__ == "__main__":
    unittest.main()
