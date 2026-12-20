import contextlib
import base64
import hashlib
import json
import sqlite3
import shutil
import tempfile
import unittest
from pathlib import Path

from mg_chain_commit_store_v2 import V2CommitStore
from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_crypto import NIST256p, SigningKey, util
import mg_chain_consensus_votes_v2 as votes_v2
from mg_chain_genesis_v2 import build_genesis_manifest, genesis_manifest_hash, genesis_state
from mg_chain_state_v2 import build_block_v2
from mg_chain_round_change_v2 import sign_v2_round_change
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mg_chain_checkpoint_record_v2 import checkpoint_record_hash_v2
from mg_chain_witness_quorum_v2 import verify_witness_quorum_v2
from mg_chain_witness_recovery_adapter_v2 import (
    trusted_recovery_tip_from_witness_quorum_v2,
)

from mg_chain_trusted_recovery_v2 import (
    V2TrustedRecoveryError, verify_trusted_recovery_v2,
)


class V2TrustedRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "chain.sqlite3")
        self.store = V2CommitStore(self.path)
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

    def tearDown(self):
        self.temp.cleanup()

    def votes_for(self, phase, block, height, parent_hash, round_number=0):
        result = []
        for key in self.keys[:3]:
            identity = validator_id_v2(key.get_verifying_key().to_der())
            vote = {
                "network": "MG-CHAIN", "chain_id": 7737005,
                "protocol_version": 2, "height": height, "round": round_number,
                "phase": phase, "block_hash": block["block_hash"],
                "parent_hash": parent_hash, "validator_id": identity,
            }
            vote["signature"] = base64.b64encode(key.sign(
                votes_v2._payload(vote), hashfunc=hashlib.sha256,
                sigencode=util.sigencode_der,
            )).decode("ascii")
            result.append(vote)
        return result

    def votes(self, phase, round_number=0):
        return self.votes_for(
            phase, self.block, 1, self.genesis_hash, round_number,
        )

    def commit(self):
        return self.store.commit_block_v2(
            self.block, self.votes("PREVOTE"), self.votes("PRECOMMIT"),
            self.validators, self.genesis, expected_height=1,
            expected_parent_hash=self.genesis_hash, round_number=0,
        )

    def round_change_bundle(self):
        lock = {
            "round": 0, "block_hash": self.block["block_hash"],
            "parent_hash": self.genesis_hash,
        }
        messages = [
            sign_v2_round_change(
                key, height=1, new_round=1, lock=lock,
            )
            for key in self.keys[:3]
        ]
        proof = {
            "height": 1, "round": 0,
            "block_hash": self.block["block_hash"],
            "parent_hash": self.genesis_hash,
            "prevotes": self.votes("PREVOTE", round_number=0),
        }
        return {
            "messages": messages,
            "lock_proofs_by_validator": {
                message["validator_id"]: proof for message in messages
            },
        }

    def commit_higher_round(self):
        evidence = self.round_change_bundle()
        return self.store.commit_block_v2(
            self.block, self.votes("PREVOTE", round_number=1),
            self.votes("PRECOMMIT", round_number=1),
            self.validators, self.genesis, expected_height=1,
            expected_parent_hash=self.genesis_hash, round_number=1,
            round_change_evidence=evidence,
        )

    def verify(self, expected_hash=None, validators=None, expected_tip=None):
        return verify_trusted_recovery_v2(
            self.store, trusted_genesis_manifest=self.manifest,
            expected_genesis_hash=expected_hash or self.genesis_hash,
            trusted_validator_public_keys=(
                self.validators if validators is None else validators
            ),
            expected_tip=expected_tip,
        )

    def test_recovery_replays_state_and_verifies_both_certificates(self):
        self.commit()
        result = self.verify()
        self.assertTrue(result["trusted"])
        self.assertTrue(result["cryptographic_certificates_verified"])
        self.assertTrue(result["state_replay_verified"])
        self.assertEqual(result["height"], 1)
        self.assertEqual(result["checkpoint_status"], "NOT_CONFIGURED")
        self.assertFalse(result["tip_externally_checkpointed"])
        self.assertFalse(result["checkpoint_advance_required"])
        self.assertFalse(result["finalized"])

    def test_published_genesis_fixture_is_accepted_as_explicit_trust_input(self):
        fixture = json.loads(
            Path(__file__).with_name("v2_genesis_manifest.json").read_text()
        )
        validators = {
            identity: bytes.fromhex(encoded)
            for identity, encoded in fixture["validators"].items()
        }
        result = verify_trusted_recovery_v2(
            self.store,
            trusted_genesis_manifest=fixture,
            expected_genesis_hash=(
                "5bc1332794746387f6a829d30b1bd47d414b9ab42131f87044ec78a1968a5150"
            ),
            trusted_validator_public_keys=validators,
        )
        self.assertEqual(result["height"], 0)
        self.assertTrue(result["trusted"])
        self.assertFalse(result["finalized"])

    def test_wrong_operator_pinned_genesis_hash_is_rejected(self):
        self.commit()
        with self.assertRaisesRegex(V2TrustedRecoveryError, "pinned hash"):
            self.verify(expected_hash="f" * 64)

    def test_validator_keys_must_match_pinned_genesis_manifest(self):
        self.commit()
        changed = dict(self.validators)
        changed.pop(next(iter(changed)))
        with self.assertRaisesRegex(V2TrustedRecoveryError, "exactly match"):
            self.verify(validators=changed)

    def test_tampered_stored_precommit_signature_is_rejected(self):
        self.commit()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            raw = db.execute(
                "SELECT precommits_json FROM v2_blocks WHERE height=1"
            ).fetchone()[0]
            votes = json.loads(raw)
            votes[0]["signature"] = base64.b64encode(b"not-a-valid-signature").decode("ascii")
            db.execute(
                "UPDATE v2_blocks SET precommits_json=? WHERE height=1",
                (json.dumps(votes, sort_keys=True, separators=(",", ":")),),
            )
        with self.assertRaises(V2TrustedRecoveryError):
            self.verify()

    def test_nonzero_round_commit_is_blocked_before_untrusted_persistence(self):
        evidence = {"valid": True, "height": 1, "new_round": 1}
        with self.assertRaisesRegex(Exception, "complete signed round-change evidence"):
            self.store.commit_block_v2(
                self.block, self.votes("PREVOTE", 1), self.votes("PRECOMMIT", 1),
                self.validators, self.genesis, expected_height=1,
                expected_parent_hash=self.genesis_hash, round_number=1,
                round_change_evidence=evidence,
            )
        self.assertEqual(self.store.get_tip()["height"], 0)

    def test_trusted_recovery_reverifies_persisted_higher_round_evidence(self):
        self.commit_higher_round()
        result = self.verify()
        self.assertTrue(result["trusted"])
        self.assertTrue(result["state_replay_verified"])
        self.assertEqual(result["height"], 1)

    def test_trusted_recovery_rejects_tampered_round_change_signature(self):
        self.commit_higher_round()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            raw = db.execute(
                "SELECT round_change_json FROM v2_blocks WHERE height=1"
            ).fetchone()[0]
            evidence = json.loads(raw)
            evidence["messages"][0]["signature"] = base64.b64encode(
                b"invalid-signature"
            ).decode("ascii")
            db.execute(
                "UPDATE v2_blocks SET round_change_json=? WHERE height=1",
                (json.dumps(evidence, sort_keys=True, separators=(",", ":")),),
            )
        with self.assertRaisesRegex(V2TrustedRecoveryError, "safe-value evidence"):
            self.verify()


    def test_trusted_recovery_succeeds_after_store_reopen(self):
        self.commit()
        self.store = V2CommitStore(self.path)
        self.assertEqual(self.store.integrity_check(), {"ok": True})
        result = self.verify()
        self.assertTrue(result["trusted"])
        self.assertTrue(result["state_replay_verified"])
        self.assertEqual(result["height"], 1)

    def test_tampered_stored_prevote_signature_is_rejected(self):
        self.commit()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            raw = db.execute(
                "SELECT prevotes_json FROM v2_blocks WHERE height=1"
            ).fetchone()[0]
            votes = json.loads(raw)
            votes[0]["signature"] = base64.b64encode(
                b"invalid-prevote-signature"
            ).decode("ascii")
            db.execute(
                "UPDATE v2_blocks SET prevotes_json=? WHERE height=1",
                (json.dumps(votes, sort_keys=True, separators=(",", ":")),),
            )
        with self.assertRaises(V2TrustedRecoveryError):
            self.verify()

    def test_duplicate_precommit_signer_is_rejected_on_recovery(self):
        self.commit()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            raw = db.execute(
                "SELECT precommits_json FROM v2_blocks WHERE height=1"
            ).fetchone()[0]
            votes = json.loads(raw)
            votes[1] = dict(votes[0])
            db.execute(
                "UPDATE v2_blocks SET precommits_json=? WHERE height=1",
                (json.dumps(votes, sort_keys=True, separators=(",", ":")),),
            )
        with self.assertRaises(V2TrustedRecoveryError):
            self.verify()

    def test_missing_precommit_certificate_is_rejected_on_recovery(self):
        self.commit()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE v2_blocks SET precommits_json='[]' WHERE height=1"
            )
        with self.assertRaisesRegex(V2TrustedRecoveryError, "certificates are missing"):
            self.verify()

    def test_tampered_stored_state_is_rejected_on_recovery(self):
        self.commit()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            raw = db.execute(
                "SELECT state_json FROM v2_blocks WHERE height=1"
            ).fetchone()[0]
            state = json.loads(raw)
            state["accounts"]["mg1-alice"]["balance"] = "999"
            db.execute(
                "UPDATE v2_blocks SET state_json=? WHERE height=1",
                (json.dumps(state, sort_keys=True, separators=(",", ":")),),
            )
        with self.assertRaises(V2TrustedRecoveryError):
            self.verify()


    def test_recovery_accepts_verified_extension_after_checkpoint_crash(self):
        self.commit()
        first_hash = self.block["block_hash"]
        first_state = self.store.get_block(1)["state"]
        second_block = build_block_v2(
            height=2, parent_hash=first_hash,
            proposer_id=next(iter(self.validators)), transactions=[],
        )
        self.store.commit_block_v2(
            second_block,
            self.votes_for("PREVOTE", second_block, 2, first_hash),
            self.votes_for("PRECOMMIT", second_block, 2, first_hash),
            self.validators, first_state, expected_height=2,
            expected_parent_hash=first_hash, round_number=0,
        )

        result = self.verify(expected_tip={
            "height": 1, "block_hash": first_hash,
        })
        self.assertTrue(result["trusted"])
        self.assertTrue(result["state_replay_verified"])
        self.assertTrue(result["checkpoint_is_ancestor"])
        self.assertEqual(result["checkpoint_height"], 1)
        self.assertEqual(result["uncheckpointed_block_count"], 1)
        self.assertEqual(
            result["checkpoint_status"],
            "VERIFIED_EXTENSION_PENDING_EXTERNAL_APPEND",
        )
        self.assertFalse(result["tip_externally_checkpointed"])
        self.assertTrue(result["checkpoint_advance_required"])
        self.assertEqual(result["height"], 2)

    def test_recovery_rejects_chain_that_diverges_at_checkpoint_height(self):
        self.commit()
        with self.assertRaisesRegex(
                V2TrustedRecoveryError, "does not extend the external rollback checkpoint"):
            self.verify(expected_tip={
                "height": 1, "block_hash": "f" * 64,
            })

    def test_recovery_rejects_checkpoint_ahead_of_local_database(self):
        with self.assertRaisesRegex(
                V2TrustedRecoveryError, "behind the external rollback checkpoint"):
            self.verify(expected_tip={
                "height": 1, "block_hash": "f" * 64,
            })

    def test_recovery_rejects_rollback_to_older_valid_database_snapshot(self):
        self.commit()
        snapshot_path = str(Path(self.temp.name) / "height-one.sqlite3")
        source = sqlite3.connect(self.path)
        snapshot = sqlite3.connect(snapshot_path)
        try:
            source.backup(snapshot)
        finally:
            snapshot.close()
            source.close()

        first_hash = self.block["block_hash"]
        first_state = self.store.get_block(1)["state"]
        second_block = build_block_v2(
            height=2, parent_hash=first_hash,
            proposer_id=next(iter(self.validators)), transactions=[],
        )
        self.store.commit_block_v2(
            second_block,
            self.votes_for("PREVOTE", second_block, 2, first_hash),
            self.votes_for("PRECOMMIT", second_block, 2, first_hash),
            self.validators, first_state, expected_height=2,
            expected_parent_hash=first_hash, round_number=0,
        )

        self.store = None
        for suffix in ("-wal", "-shm"):
            sidecar = self.path + suffix
            if Path(sidecar).exists():
                Path(sidecar).unlink()
        shutil.copy2(snapshot_path, self.path)
        self.store = V2CommitStore(self.path)

        # The old snapshot is internally valid, so only an external checkpoint
        # can distinguish it from a legitimately shorter chain.
        self.assertEqual(self.verify()["height"], 1)
        with self.assertRaisesRegex(V2TrustedRecoveryError, "behind the external rollback checkpoint"):
            self.verify(expected_tip={
                "height": 2, "block_hash": second_block["block_hash"],
            })

    def test_trusted_recovery_replays_multiple_committed_heights_after_reopen(self):
        self.commit()
        first_hash = self.block["block_hash"]
        first_state = self.store.get_block(1)["state"]
        second_block = build_block_v2(
            height=2, parent_hash=first_hash,
            proposer_id=next(iter(self.validators)), transactions=[],
        )
        self.store.commit_block_v2(
            second_block,
            self.votes_for("PREVOTE", second_block, 2, first_hash),
            self.votes_for("PRECOMMIT", second_block, 2, first_hash),
            self.validators, first_state, expected_height=2,
            expected_parent_hash=first_hash, round_number=0,
        )

        self.store = V2CommitStore(self.path)
        self.assertEqual(self.store.integrity_check(), {"ok": True})
        result = self.verify()
        self.assertTrue(result["trusted"])
        self.assertTrue(result["state_replay_verified"])
        self.assertEqual(result["height"], 2)
        self.assertEqual(result["block_count"], 2)
        self.assertEqual(result["tip_hash"], second_block["block_hash"])


    def test_witness_quorum_checkpoint_rejects_rolled_back_snapshot(self):
        self.commit()
        first_hash = self.block["block_hash"]
        snapshot_path = str(Path(self.temp.name) / "quorum-pinned-old-snapshot.sqlite3")
        source = sqlite3.connect(self.path)
        snapshot = sqlite3.connect(snapshot_path)
        try:
            source.backup(snapshot)
        finally:
            snapshot.close()
            source.close()

        first_state = self.store.get_block(1)["state"]
        second_block = build_block_v2(
            height=2, parent_hash=first_hash,
            proposer_id=next(iter(self.validators)), transactions=[],
        )
        self.store.commit_block_v2(
            second_block,
            self.votes_for("PREVOTE", second_block, 2, first_hash),
            self.votes_for("PRECOMMIT", second_block, 2, first_hash),
            self.validators, first_state, expected_height=2,
            expected_parent_hash=first_hash, round_number=0,
        )

        # Build a canonical external record for the actual height-two block.
        bootstrap = {
            "schema_version": 1, "chain_id": 7737005,
            "genesis_hash": self.genesis_hash, "height": 0,
            "block_hash": None, "sequence": 0,
            "previous_record_hash": None,
        }
        record = {
            "schema_version": 1, "chain_id": 7737005,
            "genesis_hash": self.genesis_hash, "height": 2,
            "block_hash": second_block["block_hash"], "sequence": 1,
            "previous_record_hash": checkpoint_record_hash_v2(
                bootstrap, expected_chain_id=7737005,
                expected_genesis_hash=self.genesis_hash,
            ),
        }
        pin = {
            "chain_id": 7737005, "genesis_hash": self.genesis_hash,
            "sequence": 1,
            "record_hash": checkpoint_record_hash_v2(
                record, expected_chain_id=7737005,
                expected_genesis_hash=self.genesis_hash,
            ),
        }
        private_keys = {
            f"witness-{index}": Ed25519PrivateKey.generate()
            for index in range(4)
        }
        public_keys = {
            identity: key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            for identity, key in private_keys.items()
        }
        message = (
            b"MG-CHAIN-V2-WITNESS-HEAD-PIN\x00"
            + json.dumps(
                pin, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False,
            ).encode("ascii")
        )
        signatures = [
            {"witness_id": identity, "signature": private_keys[identity].sign(message).hex()}
            for identity in ("witness-0", "witness-1", "witness-2")
        ]
        quorum = verify_witness_quorum_v2(
            pin, signatures, public_keys,
            expected_chain_id=7737005,
            expected_genesis_hash=self.genesis_hash,
        )
        expected_tip = trusted_recovery_tip_from_witness_quorum_v2(
            pin, record, quorum,
            expected_chain_id=7737005,
            expected_genesis_hash=self.genesis_hash,
        )
        self.assertEqual(expected_tip, {
            "height": 2, "block_hash": second_block["block_hash"],
        })
        self.assertFalse(quorum["rollback_resistant"])
        self.assertFalse(quorum["witness_state_independence_established"])
        self.assertFalse(quorum["finalized"])

        # The matching height-two database must pass trusted recovery first.
        accepted = self.verify(expected_tip=expected_tip)
        self.assertTrue(accepted["ok"])
        self.assertTrue(accepted["trusted"])
        self.assertTrue(accepted["state_replay_verified"])
        self.assertEqual(accepted["height"], 2)
        self.assertEqual(accepted["checkpoint_height"], 2)
        self.assertEqual(accepted["checkpoint_status"], "TIP_MATCHES_EXTERNAL_CHECKPOINT")
        self.assertTrue(accepted["tip_externally_checkpointed"])
        self.assertFalse(accepted["checkpoint_advance_required"])
        self.assertFalse(accepted["finalized"])

        # Replace the current database with the internally valid height-one copy.
        self.store = None
        for suffix in ("-wal", "-shm"):
            sidecar = self.path + suffix
            if Path(sidecar).exists():
                Path(sidecar).unlink()
        shutil.copy2(snapshot_path, self.path)
        self.store = V2CommitStore(self.path)
        self.assertEqual(self.store.get_tip()["height"], 1)
        with self.assertRaisesRegex(
            V2TrustedRecoveryError, "behind the external rollback checkpoint"
        ):
            self.verify(expected_tip=expected_tip)



if __name__ == "__main__":
    unittest.main()
