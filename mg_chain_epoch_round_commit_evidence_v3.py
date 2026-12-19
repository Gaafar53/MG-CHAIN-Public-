"""Join trusted V3 epoch, phase, round-change, and proposal evidence.

Read-only evidence gate. It does not authorize signing, execute a block,
persist state, commit a block, or establish finality.
"""
import re

from mg_chain_finality_v3 import V3CertificateError, verify_v3_phase_certificate
from mg_chain_proposal_round_evidence_v3 import (
    V3ProposalRoundEvidenceError, verify_v3_proposal_round_evidence,
)
from mg_chain_validator_transition_recovery_v3 import (
    V3TransitionRecoveryError, project_validator_set_for_height,
)


class V3EpochRoundEvidenceError(ValueError):
    """The combined V3 epoch/round/phase evidence is invalid."""


def verify_v3_epoch_round_commit_evidence(
    journal, *, height, round_number, block_hash, parent_hash,
    prevote_votes, precommit_votes, round_change_messages=None,
    trusted_initial_epoch, trusted_initial_validator_public_keys,
    expected_initial_validator_set_hash, expected_history_head_hash,
):
    """Verify all supplied evidence against one projected validator-set view.

    The transition journal is read and projected exactly once so every
    certificate and round-change message in this result uses the same
    validator-set snapshot and externally pinned history head.
    """
    if (not isinstance(expected_history_head_hash, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected_history_head_hash) is None):
        raise V3EpochRoundEvidenceError(
            "An externally pinned V3 transition history head hash is required"
        )
    try:
        projection = project_validator_set_for_height(
            journal,
            height=height,
            trusted_initial_epoch=trusted_initial_epoch,
            trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
            expected_initial_validator_set_hash=expected_initial_validator_set_hash,
            expected_history_head_hash=expected_history_head_hash,
        )
        validators = projection["validator_public_keys"]
        epoch = projection["validator_set_epoch"]
        prevote = verify_v3_phase_certificate(
            prevote_votes, validators,
            expected_validator_set_epoch=epoch,
            phase="PREVOTE", height=height, round_number=round_number,
            block_hash=block_hash, parent_hash=parent_hash,
        )
        precommit = verify_v3_phase_certificate(
            precommit_votes, validators,
            expected_validator_set_epoch=epoch,
            phase="PRECOMMIT", height=height, round_number=round_number,
            block_hash=block_hash, parent_hash=parent_hash,
        )
        proposal = verify_v3_proposal_round_evidence(
            validator_public_keys=validators,
            expected_validator_set_epoch=epoch,
            height=height, round_number=round_number,
            block_hash=block_hash, parent_hash=parent_hash,
            round_change_messages=round_change_messages,
        )
    except (V3TransitionRecoveryError, V3CertificateError,
            V3ProposalRoundEvidenceError) as error:
        raise V3EpochRoundEvidenceError(
            "Combined V3 epoch/round/phase evidence rejected: " + str(error)
        ) from error

    return {
        "valid": True,
        "height": height,
        "round": round_number,
        "block_hash": block_hash,
        "parent_hash": parent_hash,
        "validator_set_epoch": epoch,
        "validator_set_hash": projection["validator_set_hash"],
        "verified_history_head_hash": projection["verified_history_head_hash"],
        "verified_transition_count": projection["verified_transition_count"],
        "applied_transition_count": projection["applied_transition_count"],
        "prevote_valid_votes": prevote["valid_votes"],
        "precommit_valid_votes": precommit["valid_votes"],
        "phase_quorum_required": prevote["quorum_required"],
        "round_change_required": proposal["round_change_required"],
        "round_change_signers": proposal.get("round_change_signers", 0),
        "round_change_quorum": proposal.get("round_change_quorum", 0),
        "selected_lock": proposal["selected_lock"],
        "lock_binding": proposal["lock_binding"],
        "status": "VERIFIED_V3_EPOCH_ROUND_COMMIT_EVIDENCE_ONLY",
        "proposal_authorized": False,
        "signing_authorized": False,
        "committed": False,
        "finalized": False,
        "canonical_chain_changed": False,
    }
