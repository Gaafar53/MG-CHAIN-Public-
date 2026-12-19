"""Authenticated V2 checkpoint envelope verification using pinned provider keys.

Signature verification authenticates a record's origin and contents. It does
not prove provider history is append-only or rollback resistant; that remains
a separate provider durability/trust requirement.
"""
import base64
import hashlib
import json
import re

from mg_chain_crypto import (
    BadSignatureError, MalformedPointError, VerifyingKey, util,
    UnexpectedDER,
)
from mg_chain_checkpoint_record_v2 import (
    V2CheckpointRecordError,
    canonical_checkpoint_record_bytes_v2,
    validate_checkpoint_record_v2,
)

ENVELOPE_VERSION_V2 = 1
ENVELOPE_DOMAIN_V2 = b"MG-CHAIN-EXTERNAL-CHECKPOINT-v2\\x00"
MAX_ENVELOPE_BYTES = 4096
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_ENVELOPE_FIELDS = {"envelope_version", "key_id", "record", "signature"}


class V2CheckpointAuthenticationError(ValueError):
    """Checkpoint envelope is not authenticated by a pinned provider key."""


def _canonical_json_bytes(value):
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as error:
        raise V2CheckpointAuthenticationError(
            "Checkpoint envelope is not canonical JSON data"
        ) from error


def _provider_key_map(trusted_provider_public_keys):
    if not isinstance(trusted_provider_public_keys, dict) or not trusted_provider_public_keys:
        raise V2CheckpointAuthenticationError(
            "Pinned provider public-key map is required"
        )
    normalized = {}
    for key_id, der in trusted_provider_public_keys.items():
        if not isinstance(key_id, str) or not _HASH_RE.fullmatch(key_id):
            raise V2CheckpointAuthenticationError("Malformed pinned provider key ID")
        if not isinstance(der, bytes) or not der or len(der) > 1024:
            raise V2CheckpointAuthenticationError("Malformed pinned provider public key")
        try:
            key = VerifyingKey.from_der(der)
        except (UnexpectedDER, MalformedPointError, ValueError, TypeError) as error:
            raise V2CheckpointAuthenticationError(
                "Pinned provider key is not canonical P-256 DER"
            ) from error
        if key.to_der() != der or hashlib.sha256(der).hexdigest() != key_id:
            raise V2CheckpointAuthenticationError(
                "Pinned provider key ID does not match its DER key"
            )
        normalized[key_id] = key
    return normalized


def _envelope_signing_payload(envelope_body):
    return ENVELOPE_DOMAIN_V2 + _canonical_json_bytes(envelope_body)


def verify_checkpoint_envelope_v2(
    raw_envelope, trusted_provider_public_keys, *,
    expected_chain_id, expected_genesis_hash,
):
    """Verify canonical signed envelope and return its validated checkpoint record.

    trusted_provider_public_keys maps SHA-256(DER) key IDs to independently
    pinned P-256 SubjectPublicKeyInfo DER bytes. The private signing key must
    remain outside the chain database and repository.
    """
    if isinstance(raw_envelope, bytes):
        encoded = raw_envelope
        try:
            source = raw_envelope.decode("utf-8")
        except UnicodeDecodeError as error:
            raise V2CheckpointAuthenticationError(
                "Checkpoint envelope is not valid UTF-8"
            ) from error
    elif isinstance(raw_envelope, str):
        source = raw_envelope
        try:
            encoded = raw_envelope.encode("utf-8")
        except UnicodeEncodeError as error:
            raise V2CheckpointAuthenticationError(
                "Checkpoint envelope is not valid UTF-8"
            ) from error
    else:
        raise V2CheckpointAuthenticationError(
            "Checkpoint envelope must be UTF-8 text or bytes"
        )

    if not encoded or len(encoded) > MAX_ENVELOPE_BYTES:
        raise V2CheckpointAuthenticationError(
            "Checkpoint envelope is empty or exceeds the size limit"
        )

    def reject_duplicate_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise V2CheckpointAuthenticationError(
                    "Checkpoint envelope contains a duplicate key"
                )
            result[key] = value
        return result

    try:
        envelope = json.loads(
            source, object_pairs_hook=reject_duplicate_keys,
            parse_constant=lambda value: (_ for _ in ()).throw(
                V2CheckpointAuthenticationError(
                    "Checkpoint envelope contains a non-finite number"
                )
            ),
        )
    except V2CheckpointAuthenticationError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError) as error:
        raise V2CheckpointAuthenticationError(
            "Checkpoint envelope JSON is malformed"
        ) from error

    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_FIELDS:
        raise V2CheckpointAuthenticationError(
            "Checkpoint envelope fields are missing or unknown"
        )
    if (type(envelope["envelope_version"]) is not int
            or envelope["envelope_version"] != ENVELOPE_VERSION_V2):
        raise V2CheckpointAuthenticationError(
            "Unsupported checkpoint envelope version"
        )
    key_id = envelope["key_id"]
    if not isinstance(key_id, str) or not _HASH_RE.fullmatch(key_id):
        raise V2CheckpointAuthenticationError("Malformed checkpoint signer key ID")
    signature_text = envelope["signature"]
    if not isinstance(signature_text, str) or len(signature_text) > 128:
        raise V2CheckpointAuthenticationError("Malformed checkpoint signature")

    try:
        record = validate_checkpoint_record_v2(
            envelope["record"], expected_chain_id=expected_chain_id,
            expected_genesis_hash=expected_genesis_hash,
        )
    except V2CheckpointRecordError as error:
        raise V2CheckpointAuthenticationError(
            "Signed checkpoint record failed validation"
        ) from error

    canonical_record = canonical_checkpoint_record_bytes_v2(
        record, expected_chain_id=expected_chain_id,
        expected_genesis_hash=expected_genesis_hash,
    )
    body = {
        "envelope_version": ENVELOPE_VERSION_V2,
        "key_id": key_id,
        "record": record,
    }
    canonical_envelope = dict(body, signature=signature_text)
    if encoded != _canonical_json_bytes(canonical_envelope):
        raise V2CheckpointAuthenticationError(
            "Checkpoint envelope encoding is not canonical"
        )

    keys = _provider_key_map(trusted_provider_public_keys)
    key = keys.get(key_id)
    if key is None:
        raise V2CheckpointAuthenticationError(
            "Checkpoint signer is not in the pinned provider key set"
        )
    try:
        signature = base64.b64decode(signature_text, validate=True)
        if not signature or len(signature) > 72:
            raise V2CheckpointAuthenticationError(
                "Checkpoint signature has an invalid size"
            )
        key.verify(
            signature, _envelope_signing_payload(body),
            sigdecode=util.sigdecode_der,
        )
    except V2CheckpointAuthenticationError:
        raise
    except (BadSignatureError, UnexpectedDER, MalformedPointError,
            ValueError, TypeError) as error:
        raise V2CheckpointAuthenticationError(
            "Checkpoint provider signature verification failed"
        ) from error

    return {
        "record": record,
        "key_id": key_id,
        "record_hash": hashlib.sha256(canonical_record).hexdigest(),
        "envelope_hash": hashlib.sha256(encoded).hexdigest(),
        "authenticated": True,
        "rollback_resistant": False,
    }
