import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from mg_chain_checkpoint_auth_v2 import ENVELOPE_DOMAIN_V2
from mg_chain_checkpoint_authenticated_adapter_v2 import (
    V2AuthenticatedCheckpointProviderAdapter,
)
from mg_chain_checkpoint_provider_v2 import V2CheckpointProviderError
from mg_chain_checkpoint_recovery_gate_v2 import (
    verify_checkpointed_recovery_v2,
)
from mg_chain_commit_store_v2 import V2CommitStore
from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_crypto import NIST256p, SigningKey, util
from mg_chain_genesis_v2 import (
    build_genesis_manifest, genesis_manifest_hash, genesis_state,
)
from mg_chain_state_v2 import build_block_v2
import mg_chain_consensus_votes_v2 as votes_v2
from mg_chain_trusted_recovery_v2 import V2TrustedRecoveryError


class ReadOnlySignedBackend:
    def __init__(self, envelope):
        self.envelope = envelope

    def read_current_signed(self):
        return self.envelope

    def compare_and_append_signed(self, **kwargs):
        raise AssertionError("Recovery verification must not write checkpoints")


class CheckpointedRecoveryGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = V2CommitStore(str(Path(self.temp.name) / "chain.sqlite3"))
        self.keys = [
            SigningKey.from_secret_exponent(i, curve=NIST256p)
            for i in range(1, 5)
        ]
        self.validators = {
            validator_id_v2(key.get_verifying_key().to_der()):
            key.get_verifying_key().to_der()
            for key in self.keys
        }
        self.manifest = build_genesis_manifest(
            total_supply="1000",
            allocations={"mg1-alice": "1000"},
            validator_public_keys=self.validators,
        )
        self.genesis_hash = genesis_manifest_hash(self.manifest)
        self.genesis = genesis_state(self.manifest)
        self.block = build_block_v2(
            height=1, parent_hash=self.genesis_hash,
            proposer_id=next(iter(self.validators)), transactions=[],
        )
        self.chain_id = 7737005
        self.signer = SigningKey.from_secret_exponent(23, curve=NIST256p)
        self.public_der = self.signer.get_verifying_key().to_der()
        self.key_id = hashlib.sha256(self.public_der).hexdigest()

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def canonical(value):
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")

    def provider_for(self, height=0, block_hash=None, adapter_genesis_hash=None):
        record = {
            "schema_version": 1,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "height": height,
            "block_hash": block_hash,
            "sequence": height,
            "previous_record_hash": None if height == 0 else "d" * 64,
        }
        body = {
            "envelope_version": 1,
            "key_id": self.key_id,
            "record": record,
        }
        signature = self.signer.sign(
            ENVELOPE_DOMAIN_V2 + self.canonical(body),
            hashfunc=hashlib.sha256, sigencode=util.sigencode_der,
        )
        envelope = self.canonical(dict(
            body, signature=base64.b64encode(signature).decode("ascii")
        ))
        backend = ReadOnlySignedBackend(envelope)
        return V2AuthenticatedCheckpointProviderAdapter(
            backend, {self.key_id: self.public_der},
            expected_chain_id=self.chain_id,
            expected_genesis_hash=(
                self.genesis_hash if adapter_genesis_hash is None
                else adapter_genesis_hash
            ),
        )

    def votes(self, phase):
        result = []
        for key in self.keys[:3]:
            identity = validator_id_v2(key.get_verifying_key().to_der())
            vote = {
                "network": "MG-CHAIN", "chain_id": self.chain_id,
                "protocol_version": 2, "height": 1, "round": 0,
                "phase": phase, "block_hash": self.block["block_hash"],
                "parent_hash": self.genesis_hash, "validator_id": identity,
            }
            vote["signature"] = base64.b64encode(key.sign(
                votes_v2._payload(vote), hashfunc=hashlib.sha256,
                sigencode=util.sigencode_der,
            )).decode("ascii")
            result.append(vote)
        return result

    def commit_one_block(self):
        return self.store.commit_block_v2(
            self.block, self.votes("PREVOTE"), self.votes("PRECOMMIT"),
            self.validators, self.genesis, expected_height=1,
            expected_parent_hash=self.genesis_hash, round_number=0,
        )

    def verify(self, provider):
        return verify_checkpointed_recovery_v2(
            provider, self.store,
            trusted_genesis_manifest=self.manifest,
            expected_genesis_hash=self.genesis_hash,
            expected_chain_id=self.chain_id,
            trusted_validator_public_keys=self.validators,
        )

    def test_bootstrap_checkpoint_anchors_empty_genesis_state(self):
        result = self.verify(self.provider_for())
        self.assertTrue(result["trusted"])
        self.assertTrue(result["external_checkpoint_authenticated"])
        self.assertTrue(result["local_tip_externally_checkpointed"])
        self.assertEqual(result["checkpoint_status"], "TIP_MATCHES_EXTERNAL_CHECKPOINT")
        self.assertFalse(result["finalized"])

    def test_uninitialized_provider_fails_closed(self):
        provider = V2AuthenticatedCheckpointProviderAdapter(
            ReadOnlySignedBackend(None), {self.key_id: self.public_der},
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        with self.assertRaisesRegex(
            V2CheckpointProviderError, "not bootstrapped"
        ):
            self.verify(provider)

    def test_checkpoint_ahead_of_local_database_fails_closed(self):
        provider = self.provider_for(height=1, block_hash="b" * 64)
        from mg_chain_trusted_recovery_v2 import V2TrustedRecoveryError
        with self.assertRaisesRegex(
            V2TrustedRecoveryError, "behind the external rollback checkpoint"
        ):
            self.verify(provider)

    def test_wrong_genesis_identity_is_rejected_by_adapter(self):
        provider = self.provider_for(adapter_genesis_hash="f" * 64)
        with self.assertRaises(V2CheckpointProviderError):
            self.verify(provider)

    def test_recovery_gate_is_read_only(self):
        result = self.verify(self.provider_for())
        self.assertEqual(result["height"], 0)
        self.assertEqual(self.store.get_tip()["height"], 0)

    def test_local_suffix_after_checkpoint_is_verified_but_not_anchored(self):
        self.commit_one_block()
        result = self.verify(self.provider_for())
        self.assertTrue(result["trusted"])
        self.assertTrue(result["checkpoint_is_ancestor"])
        self.assertEqual(result["checkpoint_status"],
                         "VERIFIED_EXTENSION_PENDING_EXTERNAL_APPEND")
        self.assertEqual(result["uncheckpointed_block_count"], 1)
        self.assertFalse(result["local_tip_externally_checkpointed"])

    def test_checkpoint_hash_divergence_is_rejected(self):
        self.commit_one_block()
        provider = self.provider_for(height=1, block_hash="c" * 64)
        with self.assertRaisesRegex(
            V2TrustedRecoveryError, "does not extend the external rollback checkpoint"
        ):
            self.verify(provider)


if __name__ == "__main__":
    unittest.main()
