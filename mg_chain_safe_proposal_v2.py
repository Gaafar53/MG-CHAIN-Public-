"""Conservative v2 proposal-target selection from verified round-change evidence.

The selector intentionally handles only the locked-target case. If reports have
no lock or contain conflicting highest locks, it refuses to choose a proposal;
this keeps liveness disabled until the protocol's no-lock and unlock rules are
formally reviewed.
"""


class V2ProposalSelectionError(ValueError):
    """Raised when round-change evidence cannot safely select a proposal."""


def select_locked_proposal_target_v2(evidence, *, proposed_block_hash, parent_hash):
    """Return a target only when it exactly matches one unambiguous highest lock."""
    if not isinstance(evidence, dict) or evidence.get("valid") is not True:
        raise V2ProposalSelectionError("Verified round-change evidence is required")
    if evidence.get("unlocked") is not False:
        raise V2ProposalSelectionError("Round-change evidence cannot authorize unlock")
    if evidence.get("ambiguous") is True:
        raise V2ProposalSelectionError("Conflicting highest locks make proposal unsafe")
    highest = evidence.get("highest_lock")
    if highest is None:
        raise V2ProposalSelectionError(
            "No-lock round-change proposal selection is not enabled"
        )
    if (highest.get("block_hash") != proposed_block_hash
            or highest.get("parent_hash") != parent_hash):
        raise V2ProposalSelectionError(
            "Proposal does not match the highest verified lock"
        )
    return {
        "safe": True,
        "height": evidence.get("height"),
        "round": evidence.get("new_round"),
        "block_hash": proposed_block_hash,
        "parent_hash": parent_hash,
        "lock_round": highest["round"],
        "unlocked": False,
        "committed": False,
        "finalized": False,
    }
