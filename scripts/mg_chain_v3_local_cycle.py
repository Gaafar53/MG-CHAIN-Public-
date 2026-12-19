#!/usr/bin/env python3
"""Run one throwaway, local-only MG-CHAIN V3 cycle.

This is a development self-check, not a public node, wallet, or live network.
All keys and SQLite files are temporary and discarded when the process exits.
"""
import json
import os
import tempfile

from mg_chain_crypto import NIST256p, SigningKey
from mg_chain_consensus_votes_v3 import (
    create_vote_v3, validator_id_v3, validator_set_hash_v3,
)
from mg_chain_validator_transition_v3 import (
    build_validator_set_transition_v3, sign_validator_set_transition_v3,
)
from mg_chain_validator_transition_journal_v3 import V3ValidatorTransitionJournal
from mg_chain_genesis_v3 import build_genesis_manifest_v3
from mg_chain_block_v3 import build_block_v3
from mg_chain_v3_execution import build_transfer_v3
from mg_chain_v3_commit_store import V3SQLiteCommitStore


def _key_set(count=4):
    keys = [SigningKey.generate(curve=NIST256p) for _ in range(count)]
    public = {
        validator_id_v3(key.get_verifying_key().to_der()):
        key.get_verifying_key().to_der()
        for key in keys
    }
    return keys, public


def run_local_cycle():
    with tempfile.TemporaryDirectory(prefix="mg-chain-v3-check-") as directory:
        old_keys, old_public = _key_set()
        new_keys, new_public = _key_set()
        anchor = {
            "trusted_initial_epoch": 0,
            "trusted_initial_validator_public_keys": old_public,
            "expected_initial_validator_set_hash": validator_set_hash_v3(
                0, old_public
            ),
        }

        manifest = build_genesis_manifest_v3(
            total_supply="1000",
            allocations={
                "mg3-test-alice": "900",
                "mg3-test-bob": "100",
            },
            validator_public_keys=old_public,
        )

        journal = V3ValidatorTransitionJournal(
            os.path.join(directory, "validator-transitions.sqlite3")
        )
        transition = build_validator_set_transition_v3(
            old_public, new_public, current_epoch=0, activation_height=1
        )
        transition_signatures = [
            sign_validator_set_transition_v3(key, transition, old_public)
            for key in old_keys[:3]
        ]
        journal.append_transition(
            transition, transition_signatures, **anchor
        )
        history_pin = journal.verify_history(
            **anchor
        )["history_head_hash"]

        database_path = os.path.join(directory, "mg-chain-v3.sqlite3")
        store = V3SQLiteCommitStore(database_path)
        genesis_head = store.initialize_genesis(manifest)

        transfer = build_transfer_v3(
            sender="mg3-test-alice",
            recipient="mg3-test-bob",
            amount="25",
            nonce="1",
        )
        block = build_block_v3(
            parent_state=genesis_head["state"],
            height=1,
            round_number=0,
            parent_hash=genesis_head["block_hash"],
            proposer_id=validator_id_v3(new_keys[0].get_verifying_key().to_der()),
            transactions=[transfer],
        )["block"]

        def votes(phase):
            return [
                create_vote_v3(
                    key, new_public,
                    validator_set_epoch=1,
                    height=1,
                    round_number=0,
                    phase=phase,
                    block_hash=block["block_hash"],
                    parent_hash=genesis_head["block_hash"],
                )
                for key in new_keys[:3]
            ]

        committed = store.commit_candidate(
            block,
            transition_journal=journal,
            prevote_votes=votes("PREVOTE"),
            precommit_votes=votes("PRECOMMIT"),
            **anchor,
            expected_history_head_hash=history_pin,
        )

        reopened = V3SQLiteCommitStore(database_path)
        final_head = reopened.read_head()
        alice = final_head["state"]["accounts"]["mg3-test-alice"]["balance"]
        bob = final_head["state"]["accounts"]["mg3-test-bob"]["balance"]

        if final_head["height"] != 1 or alice != "875" or bob != "125":
            raise RuntimeError("Local V3 post-commit state verification failed")
        if reopened.get_block(1) != block:
            raise RuntimeError("Persisted V3 block did not survive database reopen")

        return {
            "check": "MG-CHAIN V3 LOCAL CYCLE",
            "test_only": True,
            "genesis_initialized": True,
            "transition_history_verified": True,
            "prevote_quorum_verified": True,
            "precommit_quorum_verified": True,
            "local_committed": committed["local_committed"],
            "database_reopened": True,
            "height": final_head["height"],
            "block_hash": final_head["block_hash"],
            "state_root": final_head["state_root"],
            "balances_base_units": {
                "mg3-test-alice": alice,
                "mg3-test-bob": bob,
            },
            "finalized": False,
            "public_network": False,
            "rollback_resistant": False,
            "temporary_data_discarded_on_exit": True,
        }


if __name__ == "__main__":
    print(json.dumps(run_local_cycle(), indent=2, sort_keys=True))
