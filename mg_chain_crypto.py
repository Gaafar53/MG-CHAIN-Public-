"""Native OpenSSL-backed P-256 key handling for MG-CHAIN.

This module is the first migration slice away from the pure-Python ecdsa
package. It intentionally exposes only key loading, generation, PEM storage,
and canonical SubjectPublicKeyInfo DER. Signing/verification call sites are
migrated separately so existing wire formats and golden vectors can be tested.
"""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

_CURVE = ec.SECP256R1


class CryptoBackendError(ValueError):
    """Invalid or unsupported MG-CHAIN cryptographic key material."""


def _require_p256_private_key(key):
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, _CURVE
    ):
        raise CryptoBackendError("Private key must use P-256")
    return key


def generate_private_key():
    """Generate a P-256 key using the native OpenSSL-backed provider."""
    return ec.generate_private_key(_CURVE())


def load_private_key(pem_bytes):
    """Load an unencrypted or encrypted PEM private key without exporting it."""
    if not isinstance(pem_bytes, bytes) or not pem_bytes:
        raise CryptoBackendError("Private key PEM must be non-empty bytes")
    try:
        key = serialization.load_pem_private_key(pem_bytes, password=None)
    except (TypeError, ValueError) as error:
        raise CryptoBackendError("Invalid or unsupported private key PEM") from error
    return _require_p256_private_key(key)


def private_key_to_pem(key):
    """Serialize P-256 private key in SEC1 PEM, compatible with legacy storage."""
    _require_p256_private_key(key)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_der(key):
    """Return canonical SubjectPublicKeyInfo DER used by existing mgp1 IDs."""
    _require_p256_private_key(key)
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def is_p256_private_key(key):
    return (
        isinstance(key, ec.EllipticCurvePrivateKey)
        and isinstance(key.curve, _CURVE)
    )
