"""Read-only V3 phase-certificate verification against the trusted epoch history.

This joins the transition-journal projection to V3 vote-certificate checks.
It does not activate validators, commit blocks, or establish finality.
"""
from mg_chain_finality_v3 import V3CertificateError, verify_v3_phase_certificate
from mg_chain_validator_transition_recovery_v3 import (
    V3TransitionRecoveryError, project_validator_set_for_height,
)


class V3EpochCertificateRecoveryError(ValueError):
    """Cannot verify a phase certificate against trusted epoch history."""


def verify_v3_epoch_bound_phase_certificate(
    journal, votes, *, height, phase, round_number, block_hash, parent_hash,
    trusted_initial_epoch, trusted_initial_validator_public_keys,
    expected_initial_validator_set_hash, expected_history_head_hash=None,
):
    """Verify votes using the set projected from a separately anchored history.

    The requested block height selects the scheduled validator set using the
    journal's documented inclusive activation-height convention. The supplied
    votes must themselves bind to that exact V3 epoch and set hash.
    """
    try:
        projection = project_validator_set_for_height(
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

    try:
        certificate = verify_v3_phase_certificate(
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
            "V3 phase certificate does not match the trusted validator set for this height"
        ) from error

    return {
        "valid": True,
        "height": height,
        "validator_set_epoch": projection["validator_set_epoch"],
        "validator_set_hash": projection["validator_set_hash"],
        "verified_history_head_hash": projection["verified_history_head_hash"],
        "verified_transition_count": projection["verified_transition_count"],
        "applied_transition_count": projection["applied_transition_count"],
        "phase": phase,
        "valid_votes": certificate["valid_votes"],
        "quorum_required": certificate["quorum_required"],
        "status": "VERIFIED_EPOCH_BOUND_CERTIFICATE_EVIDENCE_ONLY",
        "activated": False,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
    }
