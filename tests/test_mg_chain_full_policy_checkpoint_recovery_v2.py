"""End-to-end V2 policy, signed checkpoint, and chain recovery integration.

Uses real file-backed SQLite stores, real P-256 signatures, actual V2 block
commit/replay, and the policy-aware recovery coordinator. All keys are
deterministic test fixtures and no production key material is created.
"""
import base64
import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path

from mg_chain_checkpoint_authenticated_adapter_v2 import (
    V2AuthenticatedCheckpointProviderAdapter,
)
from mg_chain_checkpoint_provider_v2 import advance_checkpoint_v2
from mg_chain_checkpoint_record_v2 import checkpoint_record_hash_v2
from mg_chain_checkpoint_sqlite_backend_v2 import V2SQLiteSignedCheckpointBackend
from mg_chain_checkpoint_governed_policy_sqlite_store_v2 import (
    V2SQLiteGovernedPolicyStore,
)
from mg_chain_commit_store_v2 import V2CommitStore
from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_crypto import NIST256p, SigningKey, util
from mg_chain_genesis_v2 import (
    build_genesis_manifest, genesis_manifest_hash, genesis_state,
)
from mg_chain_state_v2 import build_block_v2
from mg_chain_fully_pinned_policy_recovery_gate_v2 import (\n    verify_fully_pinned_policy_aware_checkpointed_recovery_v2,\n)\nfrom mg_chain_policy_aware_recovery_gate_v2 import (
    V2PolicyAwareRecoveryGateError,
    verify_policy_aware_checkpointed_recovery_v2,
)
from test_mg_chain_checkpoint_governed_policy_history_v2 import (
    GovernedPolicyHistoryTests,
)
import mg_chain_consensus_votes_v2 as votes_v2


class FullPolicyCheckpointRecoveryIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.chain_id = 7737005

        self.validator_signers = [
            SigningKey.from_secret_exponent(i, curve=NIST256p)
            for i in range(1, 5)
        ]
        self.validators = {
            validator_id_v2(key.get_verifying_key().to_der()):
            key.get_verifying_key().to_der()
            for key in self.validator_signers
        }
        self.manifest = build_genesis_manifest(
            total_supply="1000",
            allocations={"mg1-alice": "1000"},
            validator_public_keys=self.validators,
        )
        self.genesis_hash = genesis_manifest_hash(self.manifest)
        self.genesis = genesis_state(self.manifest)
        self.block = build_block_v2(
            height=1,
            parent_hash=self.genesis_hash,
            proposer_id=next(iter(self.validators)),
            transactions=[],
        )

        self.chain_path = str(self.root / "chain.sqlite3")
        self.policy_path = str(self.root / "governed-policy.db")
        self.checkpoint_path = str(self.root / "checkpoints.sqlite3")
        self.chain_store = V2CommitStore(self.chain_path)

        # Reuse the repository's real signed-policy/governance fixtures, but
        # bind them to this test's actual V2 genesis identity.
        self.policy_fixture = GovernedPolicyHistoryTests()
        self.policy_fixture.setUp()
        self.policy_fixture.chain_id = self.chain_id
        self.policy_fixture.genesis_hash = self.genesis_hash
        self.policy_store = V2SQLiteGovernedPolicyStore(
            self.policy_path,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        history, self.policy_head, approvals = self.policy_fixture.valid()
        initialized = self.policy_store.initialize(
            history,
            self.policy_fixture.policy,
            self.policy_head,
            approvals,
            self.policy_fixture.authority_keys,
            self.policy_fixture.governance_keys,
            self.policy_fixture.governance_policy,
        )
        self.assertEqual(initialized["status"], "INITIALIZED")

        self.provider_signer = SigningKey.from_secret_exponent(
            211, curve=NIST256p,
        )
        self.provider_public_der = (
            self.provider_signer.get_verifying_key().to_der()
        )
        self.provider_key_id = hashlib.sha256(
            self.provider_public_der
        ).hexdigest()
        self.backend = self._new_backend()
        self.provider = self._new_provider()

    def _new_backend(self):
        return V2SQLiteSignedCheckpointBackend(
            self.checkpoint_path,
            self.provider_signer,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def _new_provider(self, trusted_keys=None, backend=None):
        return V2AuthenticatedCheckpointProviderAdapter(
            self.backend if backend is None else backend,
            ({self.provider_key_id: self.provider_public_der}
             if trusted_keys is None else trusted_keys),
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def _policy_kwargs(self):
        return {
            "trusted_policy_head": self.policy_head,
            "trusted_policy_authority_public_keys":
                self.policy_fixture.authority_keys,
            "pinned_governance_public_keys":
                self.policy_fixture.governance_keys,
            "governance_policy": self.policy_fixture.governance_policy,
            "trusted_genesis_manifest": self.manifest,
            "expected_genesis_hash": self.genesis_hash,
            "expected_chain_id": self.chain_id,
            "trusted_validator_public_keys": self.validators,
        }

    def _advance_checkpoint(self, height, block_hash):
        if height == 0:
            record = {
                "schema_version": 1,
                "chain_id": self.chain_id,
                "genesis_hash": self.genesis_hash,
                "height": 0,
                "block_hash": None,
                "sequence": 0,
                "previous_record_hash": None,
            }
        else:
            previous_raw = self.provider.read_current_authenticated()
            from mg_chain_checkpoint_record_v2 import (
                parse_checkpoint_record_json_v2,
            )
            previous = parse_checkpoint_record_json_v2(
                previous_raw,
                expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            )
            record = {
                "schema_version": 1,
                "chain_id": self.chain_id,
                "genesis_hash": self.genesis_hash,
                "height": height,
                "block_hash": block_hash,
                "sequence": previous["sequence"] + 1,
                "previous_record_hash": checkpoint_record_hash_v2(
                    previous,
                    expected_chain_id=self.chain_id,
                    expected_genesis_hash=self.genesis_hash,
                ),
            }
        return advance_checkpoint_v2(
            self.provider,
            record,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )

    def _votes(self, phase):
        signed = []
        for key in self.validator_signers[:3]:
            identity = validator_id_v2(key.get_verifying_key().to_der())
            vote = {
                "network": "MG-CHAIN",
                "chain_id": self.chain_id,
                "protocol_version": 2,
                "height": 1,
                "round": 0,
                "phase": phase,
                "block_hash": self.block["block_hash"],
                "parent_hash": self.genesis_hash,
                "validator_id": identity,
            }
            vote["signature"] = base64.b64encode(key.sign(
                votes_v2._payload(vote),
                hashfunc=hashlib.sha256,
                sigencode=util.sigencode_der,
            )).decode("ascii")
            signed.append(vote)
        return signed

    def _commit_block(self):
        return self.chain_store.commit_block_v2(
            self.block,
            self._votes("PREVOTE"),
            self._votes("PRECOMMIT"),
            self.validators,
            self.genesis,
            expected_height=1,
            expected_parent_hash=self.genesis_hash,
            round_number=0,
        )

    def _run_gate(self, provider=None, chain_store=None, policy_store=None):
        return verify_policy_aware_checkpointed_recovery_v2(
            self.provider if provider is None else provider,
            self.chain_store if chain_store is None else chain_store,
            self.policy_store if policy_store is None else policy_store,
            **self._policy_kwargs(),
        )

    def test_reopened_real_stores_verify_policy_checkpoint_and_committed_block(self):
        self._commit_block()
        self._advance_checkpoint(0, None)
        self._advance_checkpoint(1, self.block["block_hash"])

        # Reopen all three persistent stores before running the coordinator.
        reopened_chain = V2CommitStore(self.chain_path)
        reopened_policy = V2SQLiteGovernedPolicyStore(
            self.policy_path,
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        reopened_backend = self._new_backend()
        reopened_provider = self._new_provider(backend=reopened_backend)

        result = self._run_gate(
            provider=reopened_provider,
            chain_store=reopened_chain,
            policy_store=reopened_policy,
        )
        recovery = result["checkpoint_recovery"]
        self.assertTrue(result["policy_verified_before_recovery"])
        self.assertTrue(result["governance_approvals_verified"])
        self.assertTrue(recovery["trusted"])
        self.assertTrue(recovery["external_checkpoint_authenticated"])
        self.assertTrue(recovery["local_tip_externally_checkpointed"])
        self.assertEqual(recovery["height"], 1)
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])

    def test_checkpoint_ahead_of_empty_chain_database_fails_closed(self):
        self._advance_checkpoint(0, None)
        self._advance_checkpoint(1, self.block["block_hash"])
        with self.assertRaisesRegex(
            V2PolicyAwareRecoveryGateError,
            "Authenticated checkpoint recovery failed",
        ):
            self._run_gate()

    def test_signed_checkpoint_for_divergent_block_fails_closed(self):
        self._commit_block()
        self._advance_checkpoint(0, None)
        self._advance_checkpoint(1, "f" * 64)
        with self.assertRaisesRegex(
            V2PolicyAwareRecoveryGateError,
            "Authenticated checkpoint recovery failed",
        ):
            self._run_gate()

    def test_unpinned_checkpoint_signer_fails_after_policy_verification(self):
        self._advance_checkpoint(0, None)
        wrong_signer = SigningKey.from_secret_exponent(
            212, curve=NIST256p,
        )
        wrong_der = wrong_signer.get_verifying_key().to_der()
        wrong_id = hashlib.sha256(wrong_der).hexdigest()
        untrusted_provider = self._new_provider(
            trusted_keys={wrong_id: wrong_der},
        )
        with self.assertRaisesRegex(
            V2PolicyAwareRecoveryGateError,
            "Authenticated checkpoint recovery failed",
        ):
            self._run_gate(provider=untrusted_provider)

    def test_checkpoint_provider_outage_fails_closed(self):
        class UnavailableBackend:
            def read_current_signed(inner_self):
                raise OSError("simulated provider outage")

        unavailable = self._new_provider(
            backend=UnavailableBackend(),
        )
        with self.assertRaisesRegex(
            V2PolicyAwareRecoveryGateError,
            "Authenticated checkpoint recovery failed",
        ):
            self._run_gate(provider=unavailable)

    def test_wrong_policy_head_stops_before_checkpoint_provider_read(self):
        class MustNotReadBackend:
            def read_current_signed(inner_self):
                raise AssertionError("checkpoint provider must not be read")

        provider = self._new_provider(backend=MustNotReadBackend())
        wrong_head = dict(self.policy_head, record_hash="e" * 64)
        kwargs = self._policy_kwargs()
        kwargs["trusted_policy_head"] = wrong_head
        with self.assertRaisesRegex(
            V2PolicyAwareRecoveryGateError,
            "independent trusted pin",
        ):
            verify_policy_aware_checkpointed_recovery_v2(
                provider,
                self.chain_store,
                self.policy_store,
                **kwargs,
            )


    def test_restored_checkpoint_database_marks_local_suffix_unanchored(self):
        self._advance_checkpoint(0, None)
        snapshot_path = str(self.root / "checkpoint-bootstrap-snapshot.sqlite3")
        shutil.copy2(self.checkpoint_path, snapshot_path)

        self._commit_block()
        self._advance_checkpoint(1, self.block["block_hash"])

        # Simulate restoring an older, correctly signed SQLite checkpoint
        # snapshot while leaving the chain database at height one.
        shutil.copy2(snapshot_path, self.checkpoint_path)
        restored_backend = self._new_backend()
        restored_provider = self._new_provider(backend=restored_backend)

        result = self._run_gate(provider=restored_provider)
        recovery = result["checkpoint_recovery"]
        self.assertTrue(recovery["trusted"])
        self.assertTrue(recovery["external_checkpoint_authenticated"])
        self.assertEqual(recovery["checkpoint_status"],
                         "VERIFIED_EXTENSION_PENDING_EXTERNAL_APPEND")
        self.assertEqual(recovery["uncheckpointed_block_count"], 1)
        self.assertFalse(recovery["local_tip_externally_checkpointed"])
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])
        self.assertEqual(
            restored_backend.verify_local_history()["tip_height"], 0,
        )
        self.assertFalse(
            restored_backend.verify_local_history()["rollback_resistant"],
        )


    def _current_checkpoint_pin(self, provider=None):
        from mg_chain_checkpoint_record_v2 import parse_checkpoint_record_json_v2
        active_provider = self.provider if provider is None else provider
        record = parse_checkpoint_record_json_v2(
            active_provider.read_current_authenticated(),
            expected_chain_id=self.chain_id,
            expected_genesis_hash=self.genesis_hash,
        )
        return {
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "sequence": record["sequence"],
            "record_hash": checkpoint_record_hash_v2(
                record,
                expected_chain_id=self.chain_id,
                expected_genesis_hash=self.genesis_hash,
            ),
        }

    def test_fully_pinned_gate_checks_both_external_pins_before_chain_recovery(self):
        self._commit_block()
        self._advance_checkpoint(0, None)
        self._advance_checkpoint(1, self.block["block_hash"])
        pin = self._current_checkpoint_pin()
        result = verify_fully_pinned_policy_aware_checkpointed_recovery_v2(
            self.provider,
            self.chain_store,
            self.policy_store,
            trusted_checkpoint_head_pin=pin,
            **self._policy_kwargs(),
        )
        self.assertTrue(result["checkpoint_head_pin_verified_before_recovery"])
        self.assertTrue(result["policy_verified_before_recovery"])
        self.assertTrue(result["checkpoint_recovery"]["trusted"])
        self.assertTrue(result["checkpoint_head_pin"]["external_head_pin_matched"])
        self.assertFalse(result["rollback_resistant"])
        self.assertFalse(result["finalized"])

    def test_fully_pinned_gate_rejects_restored_provider_before_chain_recovery(self):
        self._advance_checkpoint(0, None)
        snapshot_path = str(self.root / "checkpoint-pinned-gate-snapshot.sqlite3")
        shutil.copy2(self.checkpoint_path, snapshot_path)
        self._commit_block()
        self._advance_checkpoint(1, self.block["block_hash"])
        pin = self._current_checkpoint_pin()
        shutil.copy2(snapshot_path, self.checkpoint_path)
        restored_provider = self._new_provider(backend=self._new_backend())
        with self.assertRaisesRegex(
            V2PolicyAwareRecoveryGateError,
            "External checkpoint head pin verification failed",
        ):
            verify_fully_pinned_policy_aware_checkpointed_recovery_v2(
                restored_provider,
                self.chain_store,
                self.policy_store,
                trusted_checkpoint_head_pin=pin,
                **self._policy_kwargs(),
            )


if __name__ == "__main__":
    unittest.main()
