"""Height-bound V3 certificate verification using trusted transition history.

This is a read-only integration layer. It verifies the transition journal,
projects the validator set for the certificate height, and then verifies the
phase certificate against that projected set. It does not activate, commit,
finalize, or unlock anything.
"""
import re

from mg_chain_finality_v3 import (
    V3CertificateError, verify_v3_phase_certificate,
)
from mg_chain_validator_transition_recovery_v3 import (
    V3TransitionRecoveryError, project_validator_set_for_height,
)


class V3HeightCertificateError(ValueError):
    """Height-bound certificate cannot be verified from trusted evidence."""


def verify_v3_phase_certificate_for_height(
    journal, votes, *, height, phase, round_number, block_hash, parent_hash,
    trusted_initial_epoch, trusted_initial_validator_public_keys,
    expected_initial_validator_set_hash, expected_history_head_hash=None,
):
    """Verify a phase certificate against the journal-derived set at its height.

    Activation boundary follows the documented evidence projection:
    activation_height <= height selects the new set. This is not a consensus
    activation rule until independently implemented by all protocol nodes.
    """
    if (not isinstance(expected_history_head_hash, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected_history_head_hash) is None):
        raise V3HeightCertificateError(
            "An externally pinned V3 transition history head hash is required"
        )

    try:
        projection = project_validator_set_for_height(
            journal, height=height,
            trusted_initial_epoch=trusted_initial_epoch,
            trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
            expected_initial_validator_set_hash=expected_initial_validator_set_hash,
            expected_history_head_hash=expected_history_head_hash,
        )
        certificate = verify_v3_phase_certificate(
            votes, projection["validator_public_keys"],
            expected_validator_set_epoch=projection["validator_set_epoch"],
            phase=phase, height=height, round_number=round_number,
            block_hash=block_hash, parent_hash=parent_hash,
        )
    except (V3TransitionRecoveryError, V3CertificateError) as error:
        raise V3HeightCertificateError(
            "Height-bound V3 certificate verification failed"
        ) from error

    return {
        "valid": True,
        "certificate": certificate,
        "validator_set_projection": {
            "height": projection["height"],
            "validator_set_epoch": projection["validator_set_epoch"],
            "validator_set_hash": projection["validator_set_hash"],
            "verified_history_head_hash": projection["verified_history_head_hash"],
            "verified_transition_count": projection["verified_transition_count"],
            "applied_transition_count": projection["applied_transition_count"],
        },
        "status": "VERIFIED_HEIGHT_BOUND_V3_CERTIFICATE_EVIDENCE_ONLY",
        "activated": False,
        "committed": False,
        "finalized": False,
        "unlock_authorized": False,
        "active_consensus_state_changed": False,
    }
