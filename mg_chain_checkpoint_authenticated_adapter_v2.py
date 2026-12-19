"""Adapter that enforces signed-envelope verification at the provider boundary.

The backend is responsible for linearizable CAS, durable append-only history,
and signing accepted records with a private key held outside this process's
chain-database trust domain. This adapter verifies every record it exposes.
"""
from mg_chain_checkpoint_auth_v2 import verify_checkpoint_envelope_v2
from mg_chain_checkpoint_record_v2 import (
    V2CheckpointRecordError,
    canonical_checkpoint_record_bytes_v2,
    parse_checkpoint_record_json_v2,
    checkpoint_record_hash_v2,
)
from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError


class V2AuthenticatedCheckpointProviderAdapter:
    """Adapt a signed-envelope backend to the V2 checkpoint provider protocol.

    Backend contract:
      - read_current_signed() -> signed envelope bytes, or None if uninitialized.
      - compare_and_append_signed(expected_sequence, expected_record_hash,
        next_record_bytes) -> signed envelope bytes for the appended record,
        or None if the CAS precondition is stale.
    The backend must perform compare-and-append atomically and must not claim
    rollback resistance unless its durable monotonic history actually provides it.
    """

    ALREADY_APPENDED = "ALREADY_APPENDED"
    NOT_APPENDED = "NOT_APPENDED"
    CONFLICT = "CONFLICT"

    def __init__(
        self, backend, trusted_provider_public_keys, *,
        expected_chain_id, expected_genesis_hash,
    ):
        if backend is None:
            raise V2CheckpointProviderError("Signed checkpoint backend is required")
        self._backend = backend
        self._trusted_keys = trusted_provider_public_keys
        self._chain_id = expected_chain_id
        self._genesis_hash = expected_genesis_hash

    def _verify_envelope(self, raw):
        return verify_checkpoint_envelope_v2(
            raw, self._trusted_keys,
            expected_chain_id=self._chain_id,
            expected_genesis_hash=self._genesis_hash,
        )

    def read_current_authenticated(self):
        try:
            envelope = self._backend.read_current_signed()
        except Exception as error:
            raise V2CheckpointProviderError(
                "Signed checkpoint backend read failed"
            ) from error
        if envelope is None:
            return None
        verified = self._verify_envelope(envelope)
        return canonical_checkpoint_record_bytes_v2(
            verified["record"], expected_chain_id=self._chain_id,
            expected_genesis_hash=self._genesis_hash,
        )

    def reconcile_append_outcome(
        self, *, expected_sequence, expected_record_hash, next_record_bytes,
    ):
        """Classify an ambiguous append using the authenticated current tip.

        ALREADY_APPENDED means the current signed tip is exactly the candidate.
        NOT_APPENDED means the current state still equals the expected prior tip
        (or remains empty for a bootstrap attempt).
        CONFLICT means the provider is at any other state. A latest-tip read
        cannot prove whether a candidate was appended and later superseded.
        """
        candidate = parse_checkpoint_record_json_v2(
            next_record_bytes, expected_chain_id=self._chain_id,
            expected_genesis_hash=self._genesis_hash,
        )
        try:
            envelope = self._backend.read_current_signed()
        except Exception as error:
            raise V2CheckpointProviderError(
                "Signed checkpoint backend read failed during reconciliation"
            ) from error

        if envelope is None:
            return (
                self.NOT_APPENDED
                if expected_sequence is None and expected_record_hash is None
                else self.CONFLICT
            )

        current = self._verify_envelope(envelope)["record"]
        if current == candidate:
            return self.ALREADY_APPENDED

        if expected_sequence is not None and current["sequence"] == expected_sequence:
            current_hash = checkpoint_record_hash_v2(
                current, expected_chain_id=self._chain_id,
                expected_genesis_hash=self._genesis_hash,
            )
            if current_hash == expected_record_hash:
                return self.NOT_APPENDED

        return self.CONFLICT

    def compare_and_append_authenticated(
        self, *, expected_sequence, expected_record_hash, next_record_bytes,
    ):
        try:
            next_record = parse_checkpoint_record_json_v2(
                next_record_bytes, expected_chain_id=self._chain_id,
                expected_genesis_hash=self._genesis_hash,
            )
        except V2CheckpointRecordError:
            raise
        try:
            signed_result = self._backend.compare_and_append_signed(
                expected_sequence=expected_sequence,
                expected_record_hash=expected_record_hash,
                next_record_bytes=next_record_bytes,
            )
        except Exception as error:
            raise V2CheckpointProviderError(
                "Signed checkpoint backend compare-and-append failed; reconcile its state"
            ) from error

        if signed_result is None:
            return False

        verified = self._verify_envelope(signed_result)
        if verified["record"] != next_record:
            raise V2CheckpointProviderError(
                "Backend signed a record different from the proposed checkpoint"
            )
        return True
