import base64
import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from mg_chain_crypto import public_key_der

from mg_peer_identity import describe_identity, load_or_create_identity


class PeerIdentityUtilityTests(unittest.TestCase):
    def test_identity_is_persistent_and_matches_peer_id_format(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "node.pem"
            first = load_or_create_identity(path)
            second = load_or_create_identity(path)
            self.assertEqual(
                first.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption()),
                second.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption()),
            )
            identity = describe_identity(second)
            public_der = base64.b64decode(identity["public_key_der_base64"])
            self.assertEqual(
                identity["peer_id"],
                "mgp1-" + hashlib.sha256(public_der).hexdigest(),
            )
            self.assertEqual(identity["network"], "MG-CHAIN")
            self.assertEqual(identity["chain_id"], 7737005)
            self.assertFalse(identity["private_key_exported"])
            self.assertEqual(second.curve.name, "secp256r1")
            self.assertEqual(public_der, public_key_der(second))

    def test_new_private_key_file_is_owner_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "node.pem"
            load_or_create_identity(path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_existing_private_key_permissions_are_restricted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "node.pem"
            path.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
            os.chmod(path, 0o644)
            load_or_create_identity(path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_identity_rejects_non_p256_existing_key(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wrong.pem"
            path.write_bytes(ec.generate_private_key(ec.SECP256K1()).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
            with self.assertRaisesRegex(ValueError, "P-256"):
                load_or_create_identity(path)

    def test_identity_rejects_symbolic_link(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.pem"
            target.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
            link = Path(directory) / "linked.pem"
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                load_or_create_identity(link)


if __name__ == "__main__":
    unittest.main()
