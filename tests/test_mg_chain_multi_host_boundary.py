import unittest

from mg_chain_activation import REQUIRED_GATES
from mg_chain_multi_host_boundary import (
    MultiHostBoundaryError,
    validate_public_phase_batch,
    validate_multi_host_config,
)
from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v4 import create_vote_v4, validator_set_hash_v4


def _config(**changes):
    config = {
        "environment": "public-testnet",
        "gates": {name: True for name in REQUIRED_GATES},
        "bootstrap_hosts": [{"host": "8.8.8.8", "port": 7737}],
        "validator_peer_ids": [
            "mgp1-" + ("a" * 64),
            "mgp1-" + ("b" * 64),
            "mgp1-" + ("c" * 64),
            "mgp1-" + ("d" * 64),
        ],
        "observer_peer_ids": ["mgp1-" + ("e" * 64)],
        "tls_trust_anchor": {"type": "sha256", "sha256": "f" * 64},
    }
    config.update(changes)
    return config


class MultiHostBoundaryTests(unittest.TestCase):
    def test_closed_gate_blocks_multi_host_activation(self):
        gates = {name: True for name in REQUIRED_GATES}
        gates["genesis_frozen"] = False
        with self.assertRaises(MultiHostBoundaryError):
            validate_multi_host_config(_config(gates=gates))

    def test_all_gates_allow_explicit_multi_host_config_without_io(self):
        report = validate_multi_host_config(_config())
        self.assertTrue(report["activated"])
        self.assertTrue(report["public_network"])
        self.assertTrue(report["loopback_runtime_unchanged"])

    def test_loopback_private_and_reserved_bootstrap_hosts_are_rejected(self):
        for host in ("127.0.0.1", "10.0.0.1", "192.168.1.2", "0.0.0.0"):
            with self.subTest(host=host):
                with self.assertRaises(MultiHostBoundaryError):
                    validate_multi_host_config(
                        _config(bootstrap_hosts=[{"host": host, "port": 7737}])
                    )

    def test_four_validators_are_required(self):
        with self.assertRaises(MultiHostBoundaryError):
            validate_multi_host_config(
                _config(validator_peer_ids=[
                    "mgp1-" + ("a" * 64),
                    "mgp1-" + ("b" * 64),
                ])
            )

    def test_duplicate_or_malformed_peer_ids_are_rejected(self):
        for validator_peer_ids in (
            ["mgp1-" + ("a" * 64)] * 4,
            ["invalid"] * 4,
        ):
            with self.subTest(validator_peer_ids=validator_peer_ids):
                with self.assertRaises(MultiHostBoundaryError):
                    validate_multi_host_config(
                        _config(validator_peer_ids=validator_peer_ids)
                    )

    def test_malformed_tls_trust_anchor_is_rejected(self):
        with self.assertRaises(MultiHostBoundaryError):
            validate_multi_host_config(
                _config(tls_trust_anchor={"type": "sha256", "sha256": "xyz"})
            )


class PublicPhaseBatchTests(unittest.TestCase):
    def setUp(self):
        self.keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
        import hashlib
        self.public_keys = {
            "mgp1-" + hashlib.sha256(
                key.get_verifying_key().to_der()
            ).hexdigest(): key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.epoch = 7
        self.set_hash = validator_set_hash_v4(self.epoch, self.public_keys)

    def _vote(self, index=0, **changes):
        fields = {
            "height": 101,
            "round_number": 2,
            "phase": "PREVOTE",
            "block_hash": "a" * 64,
            "parent_hash": "b" * 64,
        }
        fields.update(changes)
        return create_vote_v4(
            self.keys[index],
            self.public_keys,
            validator_set_epoch=self.epoch,
            **fields,
        )

    def test_valid_public_phase_batch_is_bounded_and_consistent(self):
        votes = [self._vote(index) for index in range(4)]
        result = validate_public_phase_batch(
            votes,
            self.public_keys,
            validator_set_epoch=self.epoch,
        )
        self.assertTrue(result["valid"])
        self.assertEqual(result["vote_count"], 4)
        self.assertEqual(result["target"]["height"], 101)

    def test_duplicate_validator_vote_is_rejected(self):
        vote = self._vote(0)
        with self.assertRaises(MultiHostBoundaryError):
            validate_public_phase_batch(
                [vote, vote],
                self.public_keys,
                validator_set_epoch=self.epoch,
            )

    def test_conflicting_target_is_rejected(self):
        first = self._vote(0)
        second = self._vote(1, block_hash="c" * 64)
        with self.assertRaises(MultiHostBoundaryError):
            validate_public_phase_batch(
                [first, second],
                self.public_keys,
                validator_set_epoch=self.epoch,
            )

    def test_wrong_epoch_signature_and_oversized_batch_are_rejected(self):
        vote = self._vote(0)
        with self.assertRaises(MultiHostBoundaryError):
            validate_public_phase_batch(
                [vote],
                self.public_keys,
                validator_set_epoch=self.epoch + 1,
            )
        with self.assertRaises(MultiHostBoundaryError):
            validate_public_phase_batch(
                [vote] * 33,
                self.public_keys,
                validator_set_epoch=self.epoch,
            )


if __name__ == "__main__":
    unittest.main()
