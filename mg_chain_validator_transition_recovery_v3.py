"""Read-only V3 validator-set projection from a trusted transition journal.

This module derives which verified validator set is scheduled for a height.
It does not activate a set, validate block votes, or alter V2 recovery.
"""
import json

from mg_chain_validator_transition_journal_v3 import (
    V3TransitionJournalError, V3ValidatorTransitionJournal,
)
from mg_chain_consensus_votes_v3 import validator_set_hash_v3


class V3TransitionRecoveryError(ValueError):
    """Cannot derive a validator-set view from trusted transition evidence."""


def project_validator_set_for_height(
    journal, *, height, trusted_initial_epoch,
    trusted_initial_validator_public_keys,
    expected_initial_validator_set_hash,
    expected_history_head_hash=None,
):
    """Return the validator set scheduled at height from one verified DB snapshot.

    Boundary rule: a transition applies to the projection at its activation
    height (height >= activation_height). This is a deterministic evidence
    projection only, not a consensus activation or vote-acceptance rule.
    """
    if type(height) is not int or height < 1:
        raise V3TransitionRecoveryError("Requested block height must be positive")
    if not isinstance(journal, V3ValidatorTransitionJournal):
        raise V3TransitionRecoveryError("A trusted V3 transition journal is required")

    db = journal._connect()
    try:
        db.execute("BEGIN")
        rows = db.execute(
            "SELECT epoch, previous_record_hash, record_hash, transition_json, signatures_json "
            "FROM v3_validator_transitions ORDER BY epoch"
        ).fetchall()
        try:
            verified = journal._verify_rows(
                rows,
                trusted_initial_epoch=trusted_initial_epoch,
                trusted_initial_validator_public_keys=trusted_initial_validator_public_keys,
                expected_initial_validator_set_hash=expected_initial_validator_set_hash,
                expected_history_head_hash=expected_history_head_hash,
            )
        except V3TransitionJournalError as error:
            raise V3TransitionRecoveryError(
                "Transition journal failed trusted recovery verification"
            ) from error
    finally:
        db.rollback()
        db.close()

    validators = dict(trusted_initial_validator_public_keys)
    epoch = trusted_initial_epoch
    set_hash = expected_initial_validator_set_hash
    applied = 0
    for row in rows:
        transition = json.loads(row[3])
        if height < transition["activation_height"]:
            break
        validators = journal._decode_next_keys(transition)
        epoch = transition["next_epoch"]
        set_hash = transition["next_validator_set_hash"]
        applied += 1

    if validator_set_hash_v3(epoch, validators) != set_hash:
        raise V3TransitionRecoveryError("Projected validator-set hash mismatch")
    return {
        "height": height,
        "validator_set_epoch": epoch,
        "validator_set_hash": set_hash,
        "validator_count": len(validators),
        "validator_public_keys": validators,
        "verified_history_head_hash": verified["history_head_hash"],
        "verified_transition_count": verified["verified_transitions"],
        "applied_transition_count": applied,
        "status": "VERIFIED_HEIGHT_PROJECTION_EVIDENCE_ONLY",
        "activated": False,
        "active_consensus_state_changed": False,
        "vote_acceptance_rule_defined": False,
    }
