"""Four-process local validator smoke test for the v2 commit path.

This is an integration harness, not a public network launcher. Each worker gets
an independent SQLite path and independently opens its own commit store. No
private key material is written to the repository or returned in the result.
"""
import base64
import hashlib
import multiprocessing
from pathlib import Path

from mg_chain_commit_store_v2 import V2CommitStore
from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_crypto import NIST256p, SigningKey, util
from mg_chain_state_v2 import build_block_v2
import mg_chain_consensus_votes_v2 as votes_v2


def _make_votes(keys, phase, block, *, round_number=0):
    result = []
    for key in keys[:3]:
        identity = validator_id_v2(key.get_verifying_key().to_der())
        vote = {
            "network": "MG-CHAIN", "chain_id": 7737005,
            "protocol_version": 2, "height": block["height"],
            "round": round_number, "phase": phase,
            "block_hash": block["block_hash"],
            "parent_hash": block["parent_hash"], "validator_id": identity,
        }
        vote["signature"] = base64.b64encode(key.sign(
            votes_v2._payload(vote), hashfunc=hashlib.sha256,
            sigencode=util.sigencode_der,
        )).decode("ascii")
        result.append(vote)
    return result


def _worker(path, block, prevotes, precommits, validators, state):
    store = V2CommitStore(path)
    result = store.commit_block_v2(
        block, prevotes, precommits, validators, state,
        expected_height=block["height"],
        expected_parent_hash=block["parent_hash"], round_number=0,
    )
    return {
        "height": result["height"], "block_hash": result["block_hash"],
        "state_root": result["state_root"],
        "committed": result["committed"], "finalized": result["finalized"],
    }


def run_four_validator_smoke(directory):
    """Run four independent local validator processes and assert convergence."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    keys = [SigningKey.generate(curve=NIST256p) for _ in range(4)]
    validators = {
        validator_id_v2(key.get_verifying_key().to_der()):
            key.get_verifying_key().to_der()
        for key in keys
    }
    state = {
        "protocol_version": 2,
        "accounts": {"mg1-alice": {"balance": "1000000000000000000", "nonce": "0"}},
        "total_supply": "1000000000000000000",
    }
    parent = "a" * 64
    block = build_block_v2(
        height=1, parent_hash=parent, proposer_id=next(iter(validators)),
        transactions=[],
    )
    prevotes = _make_votes(keys, "PREVOTE", block)
    precommits = _make_votes(keys, "PRECOMMIT", block)
    paths = [str(directory / f"validator-{index}.sqlite3") for index in range(4)]
    context = multiprocessing.get_context("spawn")
    with context.Pool(processes=4) as pool:
        results = pool.starmap(
            _worker,
            [(path, block, prevotes, precommits, validators, state) for path in paths],
        )
    fingerprints = {(item["height"], item["block_hash"], item["state_root"]) for item in results}
    if len(fingerprints) != 1 or not all(item["committed"] for item in results):
        raise RuntimeError("Independent validators did not converge on one commit")
    return {
        "validators": 4, "converged": True,
        "height": results[0]["height"], "block_hash": results[0]["block_hash"],
        "state_root": results[0]["state_root"], "finalized": False,
        "database_paths": paths,
    }
