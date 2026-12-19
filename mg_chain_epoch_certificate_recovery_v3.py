"""Read-only V3 phase-certificate verification against trusted epoch history.

This joins the transition-journal projection to V3 vote-certificate checks.
It does not activate validators, commit blocks, or establish finality.
"""
import re

from mg_chain_finality_v3 import V3CertificateError, verify_v3_phase_certificate
from mg_chain_validator_transition_recovery_v3 import (
    V3TransitionRecoveryError, project_validator_set_for_height,
)


class V3EpochCertificateRecoveryError(ValueError):
    """Cannot verify a phase certificate against trusted epoch history."""


def _project_trusted_set(
    journal, *, height, trusted_initial_epoch,
    trusted_initial_validator_public_keys,
    expected_initial_validator_set_hash, expected_history_head_hash,
):
    if (not isinstance(expected_history_head_hash, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected_history_head_hash) is None):
        raise V3EpochCertificateRecoveryError(
            "An externally pinned V3 transition history head hash is required"
        )
    try:
        return project_validator_set_for_height(
            journal,
            height=height,
            trusted_initial_epoch=trusted_initial_epoch,
            trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
            expected_initial_validator_set_hash=expected_initial_validator_set_hash,
            expected_history_head_hash=expected_history_head_hash,
        )
    except V3TransitionRecoveryError as error:
        raise V3EpochCertificateRecoveryError(
            "Trusted validator epoch history could not be recovered"
        ) from error


def _verify_projected_phase(projection, votes, *, phase, height,
                            round_number, block_hash, parent_hash):
    try:
        return verify_v3_phase_certificate(
            votes,
            projection["validator_public_keys"],
            expected_validator_set_epoch=projection["validator_set_epoch"],
            phase=phase,
            height=height,
            round_number=round_number,
            block_hash=block_hash,
            parent_hash=parent_hash,
        )
    except V3CertificateError as error:
        raise V3EpochCertificateRecoveryError(
            "V3 phase certificate does not match trusted evidence: " + str(error)
        ) from error


def _evidence_metadata(projection):
    return {
        "height": projection["height"],
        "validator_set_epoch": projection["validator_set_epoch"],
        "validator_set_hash": projection["validator_set_hash"],
        "verified_history_head_hash": projection["verified_history_head_hash"],
        "verified_transition_count": projection["verified_transition_count"],
        "applied_transition_count": projection["applied_transition_count"],
        "status": "VERIFIED_EPOCH_BOUND_CERTIFICATE_EVIDENCE_ONLY",
        "activated": False,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
    }


def verify_v3_epoch_bound_phase_certificate(
    journal, votes, *, height, phase, round_number, block_hash, parent_hash,
    trusted_initial_epoch, trusted_initial_validator_public_keys,
    expected_initial_validator_set_hash, expected_history_head_hash=None,
):
    """Verify one phase using the set projected from a separately anchored history.

    The requested height selects the scheduled validator set using the
    journal's inclusive activation-height convention. This is evidence only.
    """
    projection = _project_trusted_set(
        journal,
        height=height,
        trusted_initial_epoch=trusted_initial_epoch,
        trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
        expected_initial_validator_set_hash=expected_initial_validator_set_hash,
        expected_history_head_hash=expected_history_head_hash,
    )
    certificate = _verify_projected_phase(
        projection, votes, phase=phase, height=height,
        round_number=round_number, block_hash=block_hash,
        parent_hash=parent_hash,
    )
    result = _evidence_metadata(projection)
    result.update({
        "phase": phase,
        "valid_votes": certificate["valid_votes"],
        "quorum_required": certificate["quorum_required"],
    })
    return {"valid": True, **result}


def verify_v3_epoch_bound_phase_certificate_pair(
    journal, prevote_votes, precommit_votes, *, height, round_number,
    block_hash, parent_hash, trusted_initial_epoch,
    trusted_initial_validator_public_keys,
    expected_initial_validator_set_hash, expected_history_head_hash=None,
):
    """Verify matching PREVOTE and PRECOMMIT quorum evidence against one epoch snapshot.

    Both certificates are checked against the same projected validator set and
    exact height/round/block/parent target. This does not prove lock safety,
    authorize signing, commit a block, or establish finality.
    """
    projection = _project_trusted_set(
        journal,
        height=height,
        trusted_initial_epoch=trusted_initial_epoch,
        trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
        expected_initial_validator_set_hash=expected_initial_validator_set_hash,
        expected_history_head_hash=expected_history_head_hash,
    )
    prevote = _verify_projected_phase(
        projection, prevote_votes, phase="PREVOTE", height=height,
        round_number=round_number, block_hash=block_hash,
        parent_hash=parent_hash,
    )
    precommit = _verify_projected_phase(
        projection, precommit_votes, phase="PRECOMMIT", height=height,
        round_number=round_number, block_hash=block_hash,
        parent_hash=parent_hash,
    )
    result = _evidence_metadata(projection)
    result.update({
        "valid": True,
        "round": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "prevote_valid_votes": prevote["valid_votes"],
        "precommit_valid_votes": precommit["valid_votes"],
        "quorum_required": prevote["quorum_required"],
        "phases": ["PREVOTE", "PRECOMMIT"],
        "status": "VERIFIED_MATCHING_EPOCH_BOUND_PHASE_EVIDENCE_ONLY",
    })
    return result
