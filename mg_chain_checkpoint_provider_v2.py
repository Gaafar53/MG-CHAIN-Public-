"""Fail-closed orchestration contract for an independently trusted V2 checkpoint provider.

No concrete provider is implemented here. A conforming adapter must authenticate
read_current_authenticated(), implement linearizable compare-and-append, and keep
its rollback protection outside the chain database's failure domain.
"""
from typing import Protocol

from mg_chain_checkpoint_record_v2 import (
    V2CheckpointRecordError,
    canonical_checkpoint_record_bytes_v2,
    checkpoint_record_hash_v2,
    parse_checkpoint_record_json_v2,
    validate_checkpoint_successor_v2,
)


class V2CheckpointProviderError(RuntimeError):
    """The external checkpoint provider failed or violated its contract."""


class V2CheckpointConflict(V2CheckpointProviderError):
    """The provider's compare-and-append precondition no longer matches."""


class V2CheckpointProvider(Protocol):
    """Required behavior for a separately trusted checkpoint provider.

    read_current_authenticated must return the latest authenticated canonical
    record bytes, or None only for a never-bootstrapped provider.

    compare_and_append_authenticated must atomically append next_record_bytes
    iff the current sequence and record hash equal the supplied expected values.
    It must return exactly True on append and exactly False on a stale precondition.
    Authentication failures and provider outages must raise an exception.
    """

    def read_current_authenticated(self) -> bytes | None:
        ...

    def compare_and_append_authenticated(
        self, *, expected_sequence: int | None,
        expected_record_hash: str | None, next_record_bytes: bytes,
    ) -> bool:
        ...


def advance_checkpoint_v2(
    provider: V2CheckpointProvider, next_record, *,
    expected_chain_id: int, expected_genesis_hash: str,
):
    """Atomically advance one verified checkpoint through the provider contract.

    This function validates record identity and linkage. Provider authenticity
    and rollback resistance remain obligations of the concrete provider adapter.
    A successful return means the provider confirmed its atomic append; it does
    not mean MG-CHAIN consensus finality or production anti-rollback is active.
    """
    if provider is None:
        raise V2CheckpointProviderError("A trusted external provider is required")

    try:
        current_raw = provider.read_current_authenticated()
    except V2CheckpointProviderError:
        raise
    except Exception as error:
        raise V2CheckpointProviderError(
            "Could not authenticate/read the external checkpoint"
        ) from error

    if current_raw is None:
        next_validated = parse_checkpoint_record_json_v2(
            canonical_checkpoint_record_bytes_v2(
                next_record, expected_chain_id=expected_chain_id,
                expected_genesis_hash=expected_genesis_hash,
            ),
            expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
        if next_validated["sequence"] != 0 or next_validated["height"] != 0:
            raise V2CheckpointRecordError(
                "An uninitialized provider accepts only the bootstrap checkpoint"
            )
        expected_sequence = None
        expected_hash = None
    else:
        current = parse_checkpoint_record_json_v2(
            current_raw, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
        next_validated = validate_checkpoint_successor_v2(
            current, next_record, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
        if next_validated["height"] != current["height"] + 1:
            raise V2CheckpointRecordError(
                "Checkpoint advancement must cover exactly one next block height"
            )
        expected_sequence = current["sequence"]
        expected_hash = checkpoint_record_hash_v2(
            current, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )

    next_bytes = canonical_checkpoint_record_bytes_v2(
        next_validated, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    try:
        appended = provider.compare_and_append_authenticated(
            expected_sequence=expected_sequence,
            expected_record_hash=expected_hash,
            next_record_bytes=next_bytes,
        )
    except V2CheckpointProviderError:
        raise
    except Exception as error:
        raise V2CheckpointProviderError(
            "External checkpoint compare-and-append failed; outcome may require reconciliation"
        ) from error

    if appended is False:
        raise V2CheckpointConflict(
            "External checkpoint changed concurrently; explicit reconciliation is required"
        )
    if appended is not True:
        raise V2CheckpointProviderError(
            "Provider returned an invalid compare-and-append result"
        )

    return {
        "ok": True,
        "provider_append_confirmed": True,
        "sequence": next_validated["sequence"],
        "height": next_validated["height"],
        "block_hash": next_validated["block_hash"],
        "record_hash": checkpoint_record_hash_v2(
            next_validated, expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        ),
        "finalized": False,
    }
