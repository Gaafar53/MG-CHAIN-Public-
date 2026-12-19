"""Validation of lock proofs attached to experimental round-change evidence.

This module verifies evidence and summarizes the highest reported valid lock.
It deliberately does not choose a proposal, change a lock, authorize a vote,
commit a block, or establish finality.
"""
from mg_chain_lock_proofs import LockProofError, verify_lock_proof
from mg_chain_round_change import (
    RoundChangeError, verify_round_change_certificate,
)


class RoundChangeLockEvidenceError(ValueError):
    """Invalid or incomplete round-change lock evidence."""


def verify_round_change_lock_evidence(
    messages, validator_set, *, height, new_round, lock_proofs_by_validator
):
    """Verify every claimed lock proof and summarize the highest valid lock.

    lock_proofs_by_validator maps each validator ID with a non-null signed
    lock report to its PREVOTE-quorum proof. Missing or extra proofs are
    rejected. A conflicting highest-round result is reported as ambiguous.
    All outcomes are evidence-only and never authorize an unlock.
    """
    try:
        certificate = verify_round_change_certificate(
            messages, validator_set, height=height, new_round=new_round
        )
    except RoundChangeError as error:
        raise RoundChangeLockEvidenceError(str(error)) from error

    if not isinstance(lock_proofs_by_validator, dict):
        raise RoundChangeLockEvidenceError("Lock proofs must be a validator mapping")

    required = {
        report["validator_id"]
        for report in certificate["lock_reports"]
        if report["lock"] is not None
    }
    supplied = set(lock_proofs_by_validator)
    if supplied != required:
        raise RoundChangeLockEvidenceError(
            "Every reported lock requires exactly one proof; extra proofs are refused"
        )

    verified = []
    for report in certificate["lock_reports"]:
        identity, lock = report["validator_id"], report["lock"]
        if lock is None:
            continue
        try:
            result = verify_lock_proof(
                lock_proofs_by_validator[identity], validator_set,
                height=height, round_number=lock["round"],
                block_hash=lock["block_hash"], parent_hash=lock["parent_hash"],
            )
        except LockProofError as error:
            raise RoundChangeLockEvidenceError(
                f"Invalid lock proof reported by {identity}"
            ) from error
        proof_signers = {
            vote["validator_id"] for vote in lock_proofs_by_validator[identity]["prevotes"]
        }
        if identity not in proof_signers:
            raise RoundChangeLockEvidenceError(
                f"Lock proof does not include reporting validator {identity}"
            )
        verified.append({
            "validator_id": identity, "round": result["round"],
            "block_hash": result["block_hash"],
            "parent_hash": result["parent_hash"],
        })

    if not verified:
        return {
            "valid": True, "height": height, "new_round": new_round,
            "verified_lock_count": 0, "highest_lock": None,
            "ambiguous": False, "unlocked": False,
            "status": "VERIFIED_ROUND_CHANGE_WITHOUT_LOCK_PROOFS",
        }

    highest_round = max(item["round"] for item in verified)
    highest = [item for item in verified if item["round"] == highest_round]
    targets = {(item["block_hash"], item["parent_hash"]) for item in highest}
    if len(targets) != 1:
        return {
            "valid": True, "height": height, "new_round": new_round,
            "verified_lock_count": len(verified), "highest_lock": None,
            "ambiguous": True, "unlocked": False,
            "status": "VERIFIED_LOCK_EVIDENCE_AMBIGUOUS",
        }

    block_hash, parent_hash = next(iter(targets))
    return {
        "valid": True, "height": height, "new_round": new_round,
        "verified_lock_count": len(verified),
        "highest_lock": {
            "round": highest_round, "block_hash": block_hash,
            "parent_hash": parent_hash,
        },
        "ambiguous": False, "unlocked": False,
        "status": "VERIFIED_LOCK_EVIDENCE_ONLY",
    }
