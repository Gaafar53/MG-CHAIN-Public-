"""Paired V3 PREVOTE/PRECOMMIT certificate verification, evidence only.

Both phase certificates are checked against one height-bound validator-set
projection and one shared target. This module does not commit or finalize blocks.
"""
from mg_chain_height_bound_certificate_v3 import (
    V3HeightCertificateError,
    verify_v3_phase_certificate_for_height,
)


class V3PairedCertificateError(ValueError):
    """A paired V3 certificate could not be verified."""


def verify_v3_paired_certificates_for_height(
    journal, prevote_votes, precommit_votes, *,
    height, round_number, block_hash, parent_hash,
    trusted_initial_epoch, trusted_initial_validator_public_keys,
    expected_initial_validator_set_hash, expected_history_head_hash,
):
    """Verify PREVOTE and PRECOMMIT quorums against one shared target.

    The same trusted transition-history pin and target fields are supplied to
    both phase verifiers. Each certificate must independently satisfy quorum,
    signature, phase, epoch, validator-set, and exact-target checks.
    """
    shared = {
        "height": height,
        "round_number": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "trusted_initial_epoch": trusted_initial_epoch,
        "trusted_initial_validator_public_keys":
            trusted_initial_validator_public_keys,
        "expected_initial_validator_set_hash":
            expected_initial_validator_set_hash,
        "expected_history_head_hash": expected_history_head_hash,
    }
    try:
        prevote = verify_v3_phase_certificate_for_height(
            journal, prevote_votes, phase="PREVOTE", **shared)
        precommit = verify_v3_phase_certificate_for_height(
            journal, precommit_votes, phase="PRECOMMIT", **shared)
    except V3HeightCertificateError as error:
        raise V3PairedCertificateError(
            "Paired V3 certificate verification failed"
        ) from error

    prevote_projection = prevote["validator_set_projection"]
    precommit_projection = precommit["validator_set_projection"]
    if prevote_projection != precommit_projection:
        raise V3PairedCertificateError(
            "Paired certificates resolved to different validator-set projections"
        )

    prevote_certificate = prevote["certificate"]
    precommit_certificate = precommit["certificate"]
    binding_fields = (
        "validator_set_epoch", "validator_set_hash", "height", "round",
        "block_hash", "parent_hash",
    )
    if any(prevote_certificate[field] != precommit_certificate[field]
           for field in binding_fields):
        raise V3PairedCertificateError(
            "PREVOTE and PRECOMMIT certificates do not share one target"
        )

    return {
        "valid": True,
        "status": "VERIFIED_PAIRED_V3_CERTIFICATE_EVIDENCE_ONLY",
        "height": height,
        "round": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "validator_set_projection": prevote_projection,
        "prevote_certificate": prevote_certificate,
        "precommit_certificate": precommit_certificate,
        "committed": False,
        "finalized": False,
        "unlock_authorized": False,
        "active_consensus_state_changed": False,
    }
