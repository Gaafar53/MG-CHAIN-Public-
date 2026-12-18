"""OpenSSL-backed P-256 key and ECDSA compatibility interface for MG-CHAIN.

Key generation, loading, serialization, signing, and verification are delegated
to cryptography's native OpenSSL-backed implementation. The compatibility
surface preserves the repository's P-256 and ASN.1 DER formats; it does not
promise deterministic ECDSA signatures or encrypted-PEM loading.
"""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

_CURVE = ec.SECP256R1


class CryptoBackendError(ValueError):
    """Invalid or unsupported MG-CHAIN cryptographic key material."""


def _require_p256_private_key(key):
    if "SigningKey" in globals() and isinstance(key, SigningKey):
        key = key._key
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, _CURVE
    ):
        raise CryptoBackendError("Private key must use P-256")
    return key


def generate_private_key():
    """Generate a P-256 key using the native OpenSSL-backed provider."""
    return ec.generate_private_key(_CURVE())


def load_private_key(pem_bytes):
    """Load an unencrypted PEM private key without exporting it."""
    if not isinstance(pem_bytes, bytes) or not pem_bytes:
        raise CryptoBackendError("Private key PEM must be non-empty bytes")
    try:
        key = serialization.load_pem_private_key(pem_bytes, password=None)
    except (TypeError, ValueError) as error:
        raise CryptoBackendError("Invalid or unsupported private key PEM") from error
    return _require_p256_private_key(key)


def private_key_to_pem(key):
    """Serialize P-256 private key in SEC1 PEM, compatible with legacy storage."""
    key = _require_p256_private_key(key)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_der(key):
    """Return canonical SubjectPublicKeyInfo DER used by existing mgp1 IDs."""
    key = _require_p256_private_key(key)
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def is_p256_private_key(key):
    if "SigningKey" in globals() and isinstance(key, SigningKey):
        key = key._key
    return (
        isinstance(key, ec.EllipticCurvePrivateKey)
        and isinstance(key.curve, _CURVE)
    )


# Transitional API for migrating protocol modules without changing their
# serialized public-key or DER-signature encodings. All secret operations are
# delegated to cryptography/OpenSSL; no pure-Python elliptic-curve arithmetic
# remains in this compatibility surface.
import hashlib as _hashlib
from types import SimpleNamespace as _SimpleNamespace
from cryptography.exceptions import InvalidSignature as _InvalidSignature
from cryptography.hazmat.primitives import hashes as _hashes

class BadSignatureError(ValueError):
    """Signature verification failed."""


class UnexpectedDER(ValueError):
    """Public key DER is malformed or non-canonical."""


class MalformedPointError(ValueError):
    """Public key point is invalid."""


class _P256Curve:
    name = "secp256r1"


NIST256p = _P256Curve()
util = _SimpleNamespace(sigencode_der=object(), sigdecode_der=object())


def _hash_algorithm(hashfunc):
    if hashfunc not in (None, _hashlib.sha256):
        raise CryptoBackendError("Only SHA-256 signatures are supported")
    return _hashes.SHA256()


class VerifyingKey:
    def __init__(self, key):
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise CryptoBackendError("Public key must use P-256")
        self._key = key
        self.curve = NIST256p

    @classmethod
    def from_der(cls, der):
        if not isinstance(der, bytes) or not der:
            raise UnexpectedDER("Public key DER must be non-empty bytes")
        try:
            key = serialization.load_der_public_key(der)
        except (TypeError, ValueError) as error:
            raise UnexpectedDER("Invalid public key DER") from error
        try:
            result = cls(key)
        except CryptoBackendError as error:
            raise MalformedPointError("Public key is not P-256") from error
        if result.to_der() != der:
            raise UnexpectedDER("Public key DER is not canonical")
        return result

    def to_der(self):
        return self._key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def verify(self, signature, data, *, hashfunc=None, sigdecode=None):
        if sigdecode not in (None, util.sigdecode_der):
            raise CryptoBackendError("Only ASN.1 DER ECDSA signatures are supported")
        try:
            self._key.verify(signature, data, ec.ECDSA(_hash_algorithm(hashfunc)))
        except (_InvalidSignature, TypeError, ValueError) as error:
            raise BadSignatureError("Invalid or malformed ECDSA signature") from error
        return True


class SigningKey:
    def __init__(self, key):
        _require_p256_private_key(key)
        self._key = key
        self.curve = NIST256p

    @classmethod
    def generate(cls, *, curve=NIST256p):
        if curve is not NIST256p:
            raise CryptoBackendError("Only P-256 keys are supported")
        return cls(generate_private_key())

    @classmethod
    def from_pem(cls, pem):
        return cls(load_private_key(pem))

    @classmethod
    def from_der(cls, der):
        if not isinstance(der, bytes) or not der:
            raise CryptoBackendError("Private key DER must be non-empty bytes")
        try:
            key = serialization.load_der_private_key(der, password=None)
        except (TypeError, ValueError) as error:
            raise CryptoBackendError("Invalid private key DER") from error
        return cls(key)

    def to_der(self):
        return self._key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )

    @classmethod
    def from_string(cls, secret, *, curve=NIST256p):
        if curve is not NIST256p or not isinstance(secret, bytes) or len(secret) != 32:
            raise CryptoBackendError("A 32-byte P-256 private scalar is required")
        scalar = int.from_bytes(secret, "big")
        if scalar < 1:
            raise CryptoBackendError("P-256 private scalar must be positive")
        try:
            return cls(ec.derive_private_key(scalar, _CURVE()))
        except ValueError as error:
            raise CryptoBackendError("P-256 private scalar is out of range") from error

    @classmethod
    def from_secret_exponent(cls, secret, *, curve=NIST256p):
        if curve is not NIST256p or type(secret) is not int or secret < 1:
            raise CryptoBackendError("A positive P-256 private scalar is required")
        try:
            return cls(ec.derive_private_key(secret, _CURVE()))
        except ValueError as error:
            raise CryptoBackendError("P-256 private scalar is out of range") from error

    def get_verifying_key(self):
        return VerifyingKey(self._key.public_key())

    def to_pem(self):
        return private_key_to_pem(self._key)

    def to_string(self):
        value = self._key.private_numbers().private_value
        return value.to_bytes(32, "big")

    def sign(self, data, *, hashfunc=_hashlib.sha256, sigencode=None):
        if sigencode not in (None, util.sigencode_der):
            raise CryptoBackendError("Only ASN.1 DER ECDSA signatures are supported")
        return self._key.sign(data, ec.ECDSA(_hash_algorithm(hashfunc)))
