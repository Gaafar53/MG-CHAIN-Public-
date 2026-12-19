"""Canonical, versioned V2 external-checkpoint record validation.

This module validates record shape, identity, sequencing, and hash linkage only.
It does NOT authenticate a provider, protect provider history from rollback, or
advance a checkpoint. Callers must obtain records from an independently trusted
provider and verify the provider's authentication before relying on them.
"""
import hashlib
import json
import re


SCHEMA_VERSION_V2 = 1
_RECORD_FIELDS = {
    "schema_version", "chain_id", "genesis_hash", "height",
    "block_hash", "sequence", "previous_record_hash",
}
_HASH_RE = re.compile(r"[0-9a-f]{64}")


class V2CheckpointRecordError(ValueError):
    """An external checkpoint record is malformed or inconsistent."""


def _canonical_record_bytes(record):
    try:
        return json.dumps(
            record, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V2CheckpointRecordError(
            "Checkpoint record is not canonical JSON data"
        ) from error


def validate_checkpoint_record_v2(
    record, *, expected_chain_id, expected_genesis_hash,
):
    """Validate and return a shallow copy of a canonical checkpoint record."""
    if not isinstance(record, dict) or set(record) != _RECORD_FIELDS:
        raise V2CheckpointRecordError(
            "Checkpoint record fields are missing or unknown"
        )
    if (type(record["schema_version"]) is not int
            or record["schema_version"] != SCHEMA_VERSION_V2):
        raise V2CheckpointRecordError("Unsupported checkpoint schema version")
    if (type(record["chain_id"]) is not int
            or type(expected_chain_id) is not int
            or record["chain_id"] != expected_chain_id):
        raise V2CheckpointRecordError("Checkpoint chain ID mismatch")
    if (not isinstance(expected_genesis_hash, str)
            or not _HASH_RE.fullmatch(expected_genesis_hash)
            or record["genesis_hash"] != expected_genesis_hash
            or not isinstance(record["genesis_hash"], str)
            or not _HASH_RE.fullmatch(record["genesis_hash"])):
        raise V2CheckpointRecordError("Checkpoint genesis identity mismatch")

    for field in ("height", "sequence"):
        if type(record[field]) is not int or record[field] < 0:
            raise V2CheckpointRecordError(
                f"Checkpoint {field} must be a non-negative integer"
            )

    if record["height"] == 0:
        if record["block_hash"] is not None:
            raise V2CheckpointRecordError(
                "Height-zero checkpoint must have a null block hash"
            )
    elif (not isinstance(record["block_hash"], str)
          or not _HASH_RE.fullmatch(record["block_hash"])):
        raise V2CheckpointRecordError("Checkpoint block hash is malformed")

    if record["sequence"] == 0:
        if record["previous_record_hash"] is not None:
            raise V2CheckpointRecordError(
                "Bootstrap checkpoint must not have a previous-record hash"
            )
    elif (not isinstance(record["previous_record_hash"], str)
          or not _HASH_RE.fullmatch(record["previous_record_hash"])):
        raise V2CheckpointRecordError(
            "Non-bootstrap checkpoint requires a previous-record hash"
        )

    _canonical_record_bytes(record)
    return dict(record)


def checkpoint_record_hash_v2(
    record, *, expected_chain_id, expected_genesis_hash,
):
    """Return SHA-256 of the canonical validated record (not a signature)."""
    validated = validate_checkpoint_record_v2(
        record, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    return hashlib.sha256(_canonical_record_bytes(validated)).hexdigest()


def validate_checkpoint_successor_v2(
    previous_record, next_record, *, expected_chain_id, expected_genesis_hash,
):
    """Require a consecutive record sequence and strictly advancing height."""
    previous = validate_checkpoint_record_v2(
        previous_record, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    following = validate_checkpoint_record_v2(
        next_record, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    previous_hash = checkpoint_record_hash_v2(
        previous, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    if following["sequence"] != previous["sequence"] + 1:
        raise V2CheckpointRecordError(
            "Checkpoint record sequence must advance by exactly one"
        )
    if following["previous_record_hash"] != previous_hash:
        raise V2CheckpointRecordError(
            "Checkpoint record does not link to the previous record"
        )
    if following["height"] <= previous["height"]:
        raise V2CheckpointRecordError(
            "Checkpoint height must advance strictly"
        )
    return following

def parse_checkpoint_record_json_v2(
    raw, *, expected_chain_id, expected_genesis_hash,
):
    """Parse canonical UTF-8 JSON, rejecting duplicate keys and alternate encodings."""
    if isinstance(raw, bytes):
        try:
            encoded = raw
            source = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise V2CheckpointRecordError(
                "Checkpoint record is not valid UTF-8"
            ) from error
    elif isinstance(raw, str):
        source = raw
        try:
            encoded = raw.encode("utf-8")
        except UnicodeEncodeError as error:
            raise V2CheckpointRecordError(
                "Checkpoint record is not valid UTF-8"
            ) from error
    else:
        raise V2CheckpointRecordError("Checkpoint JSON must be text or bytes")

    def reject_duplicate_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise V2CheckpointRecordError(
                    "Checkpoint JSON contains a duplicate key"
                )
            result[key] = value
        return result

    try:
        parsed = json.loads(
            source, object_pairs_hook=reject_duplicate_keys,
            parse_constant=lambda value: (_ for _ in ()).throw(
                V2CheckpointRecordError(
                    "Checkpoint JSON contains a non-finite number"
                )
            ),
        )
    except V2CheckpointRecordError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError) as error:
        raise V2CheckpointRecordError("Checkpoint JSON is malformed") from error

    validated = validate_checkpoint_record_v2(
        parsed, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    if encoded != _canonical_record_bytes(validated):
        raise V2CheckpointRecordError(
            "Checkpoint JSON encoding is not canonical"
        )
    return validated


def canonical_checkpoint_record_bytes_v2(
    record, *, expected_chain_id, expected_genesis_hash,
):
    """Return the unique canonical UTF-8 encoding of a validated record."""
    validated = validate_checkpoint_record_v2(
        record, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    return _canonical_record_bytes(validated)
