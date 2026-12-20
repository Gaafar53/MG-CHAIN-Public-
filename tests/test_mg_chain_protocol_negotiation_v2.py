import unittest

from mg_chain_protocol_negotiation_v2 import (
    VersionNegotiationError,
    create_version_hello,
    negotiate_version,
    validate_version_hello,
)


class ProtocolNegotiationV2Tests(unittest.TestCase):
    def test_matching_active_version_is_selected(self):
        remote = create_version_hello(active_version=2, supported_versions=[1, 2])
        result = negotiate_version(
            local_active_version=2,
            local_supported_versions=[1, 2],
            remote_message=remote,
        )
        self.assertEqual(result["protocol_version"], 2)

    def test_remote_advertisement_cannot_downgrade_local_active_version(self):
        remote = create_version_hello(active_version=1, supported_versions=[1, 2])
        with self.assertRaisesRegex(VersionNegotiationError, "downgrade"):
            negotiate_version(
                local_active_version=2,
                local_supported_versions=[1, 2],
                remote_message=remote,
            )

    def test_remote_without_local_active_version_is_rejected(self):
        remote = create_version_hello(active_version=1, supported_versions=[1])
        with self.assertRaisesRegex(VersionNegotiationError, "mismatch"):
            negotiate_version(
                local_active_version=2,
                local_supported_versions=[2],
                remote_message=remote,
            )

    def test_active_version_must_be_locally_supported(self):
        with self.assertRaises(VersionNegotiationError):
            create_version_hello(active_version=2, supported_versions=[1])

    def test_supported_versions_must_be_sorted_and_unique(self):
        for versions in ([2, 1], [1, 1], [], [0, 1], [1, 256]):
            with self.subTest(versions=versions):
                with self.assertRaises(VersionNegotiationError):
                    create_version_hello(active_version=1, supported_versions=versions)

    def test_unknown_fields_and_wrong_context_are_rejected(self):
        message = create_version_hello(active_version=1, supported_versions=[1, 2])
        message["extra"] = True
        with self.assertRaises(VersionNegotiationError):
            validate_version_hello(message)
        message = create_version_hello(active_version=1, supported_versions=[1, 2])
        message["chain_id"] = 99
        with self.assertRaises(VersionNegotiationError):
            validate_version_hello(message)


if __name__ == "__main__":
    unittest.main()
