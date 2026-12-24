import copy
import base64
import unittest
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature,
)

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_signed_transaction_v4 import (
    SignedTransactionV4Error,
    P256_ORDER,
    build_signed_transfer_v4,
    derive_address_v4,
    verify_signed_transfer_v4,
)


class SignedTransactionV4Tests(unittest.TestCase):
    def setUp(self):
        self.sender_key = SigningKey.from_secret_exponent(17, curve=NIST256p)
        self.recipient_key = SigningKey.from_secret_exponent(29, curve=NIST256p)
        self.recipient = derive_address_v4(
            self.recipient_key.get_verifying_key().to_der()
        )

    def transaction(self):
        return build_signed_transfer_v4(
            self.sender_key, recipient=self.recipient,
            amount="1000000000000000000", nonce="1",
        )

    def test_signed_transfer_proves_sender_address_ownership(self):
        transaction = self.transaction()
        verified = verify_signed_transfer_v4(transaction)
        self.assertTrue(verified["valid"])
        self.assertEqual(
            verified["address"],
            derive_address_v4(self.sender_key.get_verifying_key().to_der()),
        )
        self.assertEqual(verified["chain_id"], 7737005)
        self.assertEqual(verified["protocol_version"], 4)
        self.assertFalse(verified["committed"])
        self.assertFalse(verified["finalized"])

    def test_sender_cannot_be_spoofed_with_another_valid_address(self):
        transaction = self.transaction()
        transaction["payload"]["sender"] = self.recipient
        with self.assertRaisesRegex(SignedTransactionV4Error, "does not own"):
            verify_signed_transfer_v4(transaction)

    def test_signature_binds_every_transfer_field(self):
        transaction = self.transaction()
        for field, replacement in (("amount", "2"), ("nonce", "2"),
                                   ("recipient", derive_address_v4(
                                       SigningKey.from_secret_exponent(
                                           31, curve=NIST256p
                                       ).get_verifying_key().to_der()
                                   ))):
            altered = copy.deepcopy(transaction)
            altered["payload"][field] = replacement
            with self.subTest(field=field):
                with self.assertRaises(SignedTransactionV4Error):
                    verify_signed_transfer_v4(altered)

    def test_chain_and_protocol_are_signature_domains(self):
        for field, value in (("chain_id", 7737006),
                             ("protocol_version", 3),
                             ("network", "OTHER-CHAIN")):
            altered = self.transaction()
            altered[field] = value
            with self.subTest(field=field):
                with self.assertRaises(SignedTransactionV4Error):
                    verify_signed_transfer_v4(altered)

    def test_signed_integer_strings_must_be_canonical_and_nonzero(self):
        for field, value in (("amount", "0"), ("amount", "01"),
                             ("nonce", "0"), ("nonce", "+1")):
            altered = self.transaction()
            altered["payload"][field] = value
            with self.subTest(field=field, value=value):
                with self.assertRaises(SignedTransactionV4Error):
                    verify_signed_transfer_v4(altered)

    def test_transaction_id_is_stable_across_valid_ecdsa_signatures(self):
        first = self.transaction()
        second = self.transaction()
        first_result = verify_signed_transfer_v4(first)
        second_result = verify_signed_transfer_v4(second)
        self.assertEqual(first_result["transaction_id"],
                         second_result["transaction_id"])

    def test_wrong_signing_key_cannot_build_sender_identity(self):
        with self.assertRaises(SignedTransactionV4Error):
            build_signed_transfer_v4(
                object(), recipient=self.recipient, amount="1", nonce="1",
            )

    def test_malformed_signature_is_rejected(self):
        transaction = self.transaction()
        transaction["signature"] = "%%%"
        with self.assertRaises(SignedTransactionV4Error):
            verify_signed_transfer_v4(transaction)

    def test_equivalent_high_s_signature_is_rejected_as_noncanonical(self):
        transaction = self.transaction()
        raw_signature = base64.b64decode(transaction["signature"], validate=True)
        r, s = decode_dss_signature(raw_signature)
        high_s = P256_ORDER - s
        transaction["signature"] = base64.b64encode(
            encode_dss_signature(r, high_s)
        ).decode("ascii")
        with self.assertRaisesRegex(SignedTransactionV4Error, "low-S"):
            verify_signed_transfer_v4(transaction)


if __name__ == "__main__":
    unittest.main()
