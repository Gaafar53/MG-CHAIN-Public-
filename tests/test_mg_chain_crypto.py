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
