import hashlib
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from mg_chain_crypto import (
    BadSignatureError, CryptoBackendError, MalformedPointError,
    NIST256p, SigningKey, VerifyingKey, util,
)


class NativeCryptoBackendTests(unittest.TestCase):
    def test_p256_pem_and_public_der_round_trip(self):
        key = SigningKey.generate(curve=NIST256p)
        restored = SigningKey.from_pem(key.to_pem())
        self.assertEqual(
            key.get_verifying_key().to_der(),
            restored.get_verifying_key().to_der(),
        )

    def test_private_der_round_trip(self):
        key = SigningKey.from_secret_exponent(7, curve=NIST256p)
        restored = SigningKey.from_der(key.to_der())
        self.assertEqual(key.to_string(), restored.to_string())

    def test_der_signature_verifies_and_binds_message(self):
        key = SigningKey.generate(curve=NIST256p)
        public = VerifyingKey.from_der(key.get_verifying_key().to_der())
        message = b"MG-CHAIN native crypto compatibility test"
        signature = key.sign(
            message, hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        self.assertTrue(public.verify(
            signature, message, hashfunc=hashlib.sha256,
            sigdecode=util.sigdecode_der,
        ))
        with self.assertRaises(BadSignatureError):
            public.verify(
                signature, message + b" altered", hashfunc=hashlib.sha256,
                sigdecode=util.sigdecode_der,
            )
        with self.assertRaises(BadSignatureError):
            public.verify(
                b"not a DER signature", message, hashfunc=hashlib.sha256,
                sigdecode=util.sigdecode_der,
            )


    def test_fixed_sec1_pem_and_spki_der_compatibility_fixture(self):
        # Fixed P-256 SEC1/SPKI fixture. It validates the legacy wire formats;
        # it is not represented as a captured production wallet backup.
        import base64

        legacy_pem = (
            b"-----BEGIN EC PRIVATE KEY-----\n"
            b"MHcCAQEEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHoAoGCCqGSM49\n"
            b"AwEHoUQDQgAEjlM7b6C/e0YluzBmfAH7YH75+LioD+9bMAYocDGHsqNz6x294DMY\n"
            b"Nm0Gn4Om9ZAAU8c2M8sEGyHFXhqGwfQAtA==\n"
            b"-----END EC PRIVATE KEY-----\n"
        )
        expected_public_der = base64.b64decode(
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEjlM7b6C/e0YluzBmfAH7YH75+LioD+9bMAYocDGHsqNz6x294DMYNm0Gn4Om9ZAAU8c2M8sEGyHFXhqGwfQAtA=="
        )
        key = SigningKey.from_pem(legacy_pem)
        self.assertEqual(
            key.get_verifying_key().to_der(),
            expected_public_der,
        )
        self.assertEqual(
            __import__("hashlib").sha256(expected_public_der).hexdigest(),
            "11086649cd3e5d1892200a4200b165bbea5c9f9b47ca83792d4f9a1ef0dc8921",
        )
        self.assertEqual(
            VerifyingKey.from_der(expected_public_der).to_der(),
            expected_public_der,
        )
        public = key.get_verifying_key()
        signature = key.sign(
            b"legacy PEM private key consistency",
            hashfunc=hashlib.sha256,
            sigencode=util.sigencode_der,
        )
        self.assertTrue(public.verify(
            signature,
            b"legacy PEM private key consistency",
            hashfunc=hashlib.sha256,
            sigdecode=util.sigdecode_der,
        ))

    def test_fixed_der_signature_compatibility_fixture(self):
        import base64

        public_der = base64.b64decode(
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEjlM7b6C/e0YluzBmfAH7YH75+LioD+9bMAYocDGHsqNz6x294DMYNm0Gn4Om9ZAAU8c2M8sEGyHFXhqGwfQAtA=="
        )
        signature = base64.b64decode(
            "MEUCIQDguIFbakphhA/3j1c2qGomP/uuDhdj90VxAxBw3GE/MwIgIX77YqxlFbI6VHES8kI40q3vnTCzZcaHODE/0vKOOJo="
        )
        public = VerifyingKey.from_der(public_der)
        self.assertTrue(public.verify(
            signature,
            b"MG-CHAIN legacy format fixture",
            hashfunc=hashlib.sha256,
            sigdecode=util.sigdecode_der,
        ))

    def test_rejects_zero_and_out_of_range_private_scalars(self):
        with self.assertRaises(CryptoBackendError):
            SigningKey.from_string(b"\\x00" * 32)
        with self.assertRaises(CryptoBackendError):
            SigningKey.from_string(b"\\xff" * 32)

    def test_rejects_non_p256_public_key(self):
        key = ec.generate_private_key(ec.SECP256K1())
        der = key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        with self.assertRaises(MalformedPointError):
            VerifyingKey.from_der(der)

    def test_rejects_malformed_private_and_public_der(self):
        with self.assertRaises(CryptoBackendError):
            SigningKey.from_der(b"not DER")
        with self.assertRaises((CryptoBackendError, ValueError)):
            VerifyingKey.from_der(b"not DER")


if __name__ == "__main__":
    unittest.main()
