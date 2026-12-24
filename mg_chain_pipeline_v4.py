"""Experimental V4 genesis-to-first-block staging; never commits or finalizes.

This module binds a candidate V4 genesis manifest to its first child block.
It deliberately does not invoke consensus, persist state, or alter canonical
chain data, and must not be used as a public-network launch path.
"""
from mg_chain_block_v4 import V4BlockError, execute_block_v4
from mg_chain_genesis_v4 import (
    V4GenesisError,
    genesis_hash_v4,
    genesis_state_root_v4,
    genesis_state_v4,
)
from mg_chain_finality_v4 import V4CertificateError, verify_v4_phase_certificate


class V4PipelineError(ValueError):
    """A V4 genesis-linked block failed candidate validation or execution."""


def stage_genesis_child_block_v4(manifest, block):
    """Validate and execute height 1 against the explicit candidate genesis.

    The block's parent hash must equal the candidate manifest's genesis hash.
    The result is an in-memory candidate only; no consensus certificate,
    persistence, canonical commit, or finality is provided.
    """
    try:
        candidate_genesis_hash = genesis_hash_v4(manifest)
        initial_state = genesis_state_v4(manifest)
        initial_state_root = genesis_state_root_v4(manifest)
        execution = execute_block_v4(
            block,
            initial_state,
            expected_height=1,
            expected_parent_hash=candidate_genesis_hash,
        )
    except (V4GenesisError, V4BlockError) as error:
        raise V4PipelineError(str(error)) from error

    return {
        "valid": True,
        "protocol_version": 4,
        "genesis_hash": candidate_genesis_hash,
        "genesis_state_root": initial_state_root,
        "height": execution["height"],
        "parent_hash": candidate_genesis_hash,
        "block_hash": execution["block_hash"],
        "transaction_count": execution["transaction_count"],
        "candidate_state": execution["state"],
        "candidate_state_root": execution["state_root"],
        "supply_conserved": execution["supply_conserved"],
        "staged": True,
        "committed": False,
        "finalized": False,
        "persisted": False,
        "canonical_chain_changed": False,
    }


def stage_certified_genesis_child_block_v4(
    manifest, block, prevotes, precommits, validator_public_keys, *,
    validator_set_epoch, round_number,
):
    """Stage a genesis child only with matching V4 phase-certificate evidence.

    This validates signatures and quorum evidence for PREVOTE and PRECOMMIT,
    but does not implement a consensus state machine, anti-equivocation locks,
    unlock rules, persistence, canonical commit, or finality.
    """
    staged = stage_genesis_child_block_v4(manifest, block)
    try:
        target = {
            "expected_validator_set_epoch": validator_set_epoch,
            "height": staged["height"],
            "round_number": round_number,
            "block_hash": staged["block_hash"],
            "parent_hash": staged["parent_hash"],
        }
        prevote_certificate = verify_v4_phase_certificate(
            prevotes, validator_public_keys, phase="PREVOTE", **target)
        precommit_certificate = verify_v4_phase_certificate(
            precommits, validator_public_keys, phase="PRECOMMIT", **target)
    except V4CertificateError as error:
        raise V4PipelineError(str(error)) from error
    return {
        **staged,
        "prevote_certificate": prevote_certificate,
        "precommit_certificate": precommit_certificate,
        "quorum_evidence_verified": True,
        "committed": False,
        "finalized": False,
    }


def stage_certified_block_v4(
    block, parent_state, prevotes, precommits, validator_public_keys, *,
    expected_height, expected_parent_hash, validator_set_epoch, round_number,
):
    """Stage any V4 height against an explicitly supplied parent state/hash.

    Parent-state ancestry is the caller's responsibility: this helper validates
    deterministic execution and matching PREVOTE/PRECOMMIT evidence only. It
    does not choose a fork, persist a canonical tip, unlock, commit, or finalize.
    """
    try:
        execution = execute_block_v4(
            block, parent_state, expected_height=expected_height,
            expected_parent_hash=expected_parent_hash,
        )
        target = {
            "expected_validator_set_epoch": validator_set_epoch,
            "height": execution["height"],
            "round_number": round_number,
            "block_hash": execution["block_hash"],
            "parent_hash": expected_parent_hash,
        }
        prevote_certificate = verify_v4_phase_certificate(
            prevotes, validator_public_keys, phase="PREVOTE", **target)
        precommit_certificate = verify_v4_phase_certificate(
            precommits, validator_public_keys, phase="PRECOMMIT", **target)
    except (V4BlockError, V4CertificateError) as error:
        raise V4PipelineError(str(error)) from error
    return {
        "valid": True,
        "protocol_version": 4,
        "height": execution["height"],
        "parent_hash": expected_parent_hash,
        "block_hash": execution["block_hash"],
        "transaction_count": execution["transaction_count"],
        "candidate_state": execution["state"],
        "candidate_state_root": execution["state_root"],
        "supply_conserved": execution["supply_conserved"],
        "prevote_certificate": prevote_certificate,
        "precommit_certificate": precommit_certificate,
        "quorum_evidence_verified": True,
        "staged": True,
        "committed": False,
        "finalized": False,
        "persisted": False,
        "canonical_chain_changed": False,
    }
