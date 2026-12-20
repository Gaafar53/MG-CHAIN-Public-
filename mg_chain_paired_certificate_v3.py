"""Paired V3 PREVOTE/PRECOMMIT verification from one trusted projection.

Both phase certificates are checked against a single validator-set projection
and a single verified transition-history head. Evidence only: no commit/finality.
"""
import re

from mg_chain_finality_v3 import V3CertificateError, verify_v3_phase_certificate
from mg_chain_validator_transition_recovery_v3 import (
    V3TransitionRecoveryError, project_validator_set_for_height,
)


class V3PairedCertificateError(ValueError):
    """A paired V3 certificate could not be verified."""


def verify_v3_paired_certificates_for_height(
    journal, prevote_votes, precommit_votes, *,
    height, round_number, block_hash, parent_hash,
    trusted_initial_epoch, trusted_initial_validator_public_keys,
    expected_initial_validator_set_hash, expected_history_head_hash,
):
    """Verify both phases against one journal projection and identical target."""
    if (not isinstance(expected_history_head_hash, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected_history_head_hash) is None):
        raise V3PairedCertificateError(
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
        validators = projection["validator_public_keys"]
        epoch = projection["validator_set_epoch"]
        prevote = verify_v3_phase_certificate(
            prevote_votes, validators, expected_validator_set_epoch=epoch,
            phase="PREVOTE", height=height, round_number=round_number,
            block_hash=block_hash, parent_hash=parent_hash,
        )
        precommit = verify_v3_phase_certificate(
            precommit_votes, validators, expected_validator_set_epoch=epoch,
            phase="PRECOMMIT", height=height, round_number=round_number,
            block_hash=block_hash, parent_hash=parent_hash,
        )
    except (V3TransitionRecoveryError, V3CertificateError) as error:
        raise V3PairedCertificateError(
            "Paired V3 certificate verification failed"
        ) from error

    binding_fields = (
        "validator_set_epoch", "validator_set_hash", "height", "round",
        "block_hash", "parent_hash",
    )
    if any(prevote[field] != precommit[field] for field in binding_fields):
        raise V3PairedCertificateError(
            "PREVOTE and PRECOMMIT certificates do not share one target"
        )

    validator_projection = {
        "height": projection["height"],
        "validator_set_epoch": epoch,
        "validator_set_hash": projection["validator_set_hash"],
        "verified_history_head_hash": projection["verified_history_head_hash"],
        "verified_transition_count": projection["verified_transition_count"],
        "applied_transition_count": projection["applied_transition_count"],
    }
    return {
        "valid": True,
        "status": "VERIFIED_PAIRED_V3_CERTIFICATE_EVIDENCE_ONLY",
        "height": height,
        "round": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "validator_set_projection": validator_projection,
        "prevote_certificate": prevote,
        "precommit_certificate": precommit,
        "committed": False,
        "finalized": False,
        "unlock_authorized": False,
        "active_consensus_state_changed": False,
    }
