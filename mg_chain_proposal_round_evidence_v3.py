"""Bind V3 non-zero-round proposal evidence to verified round-change locks.

This is a pre-proposal evidence check only. It does not authorize voting,
execute a block, commit state, or establish finality.
"""
import re

from mg_chain_round_change_v3 import (
    V3RoundChangeError, verify_round_change_certificate_v3,
)

HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class V3ProposalRoundEvidenceError(ValueError):
    """Invalid or lock-inconsistent V3 proposal round evidence."""


def verify_v3_proposal_round_evidence(
    *, validator_public_keys, expected_validator_set_epoch,
    height, round_number, block_hash, parent_hash,
    round_change_messages=None,
):
    if type(expected_validator_set_epoch) is not int or expected_validator_set_epoch < 0:
        raise V3ProposalRoundEvidenceError("Invalid validator-set epoch")
    if type(height) is not int or height < 1:
        raise V3ProposalRoundEvidenceError("Proposal height must be positive")
    if type(round_number) is not int or round_number < 0:
        raise V3ProposalRoundEvidenceError("Proposal round must be non-negative")
    if not isinstance(block_hash, str) or not HASH_RE.fullmatch(block_hash):
        raise V3ProposalRoundEvidenceError("Invalid proposal block hash")
    if not isinstance(parent_hash, str) or not HASH_RE.fullmatch(parent_hash):
        raise V3ProposalRoundEvidenceError("Invalid proposal parent hash")

    if round_number == 0:
        if round_change_messages not in (None, []):
            raise V3ProposalRoundEvidenceError(
                "Round-zero proposal must not carry a prior-round certificate")
        return {
            "valid": True, "height": height, "round": 0,
            "block_hash": block_hash, "parent_hash": parent_hash,
            "round_change_required": False, "selected_lock": None,
            "lock_binding": "NO_PRIOR_ROUND",
            "status": "VERIFIED_V3_PROPOSAL_ROUND_EVIDENCE_ONLY",
            "proposal_authorized": False, "committed": False,
            "finalized": False,
        }

    try:
        change = verify_round_change_certificate_v3(
            round_change_messages, validator_public_keys,
            expected_validator_set_epoch=expected_validator_set_epoch,
            expected_height=height, expected_new_round=round_number,
        )
    except V3RoundChangeError as error:
        raise V3ProposalRoundEvidenceError(
            "Invalid prior-round change certificate") from error

    selected = change["selected_lock"]
    if selected is not None and (
        selected["block_hash"] != block_hash
        or selected["parent_hash"] != parent_hash
    ):
        raise V3ProposalRoundEvidenceError(
            "Proposal conflicts with the highest verified lock")
    return {
        "valid": True, "height": height, "round": round_number,
        "block_hash": block_hash, "parent_hash": parent_hash,
        "round_change_required": True, "selected_lock": selected,
        "lock_binding": "MATCHES_HIGHEST_LOCK" if selected else "NO_LOCK_IN_QUORUM",
        "round_change_signers": change["valid_signers"],
        "round_change_quorum": change["quorum_required"],
        "status": "VERIFIED_V3_PROPOSAL_ROUND_EVIDENCE_ONLY",
        "proposal_authorized": False, "committed": False,
        "finalized": False,
    }
