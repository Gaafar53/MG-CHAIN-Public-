"""Trusted-input recovery verifier for the experimental V2 commit store.

This is a read-only verifier. It requires an operator-pinned genesis manifest
hash and an independently supplied validator key map. It replays every stored block from genesis and verifies PREVOTE/PRECOMMIT
signatures. For non-zero rounds it also revalidates the persisted signed
round-change quorum and every attached lock proof before checking the selected
safe proposal target. It remains read-only and does not activate finality.
"""
import re

from mg_chain_finality_v2 import (
    V2FinalityEvidenceError, verify_precommit_certificate_v2,
)
from mg_chain_genesis_v2 import (
    GenesisManifestError, genesis_manifest_hash, genesis_state,
    validate_genesis_manifest,
)
from mg_chain_pipeline_v2 import V2PipelineError, validate_and_stage_block_v2
from mg_chain_state_v2 import V2ValidationError, state_root_v2
from mg_chain_consensus_votes_v2 import validator_id_v2
from mg_chain_commit_store_v2 import V2CommitStoreError
from mg_chain_round_change_v2 import (
    V2RoundChangeError, verify_v2_round_change_certificate,
)
from mg_chain_safe_proposal_v2 import (
    V2ProposalSelectionError, select_locked_proposal_target_v2,
)


class V2TrustedRecoveryError(ValueError):
    """Stored chain cannot be authenticated against explicit trusted inputs."""


def _trusted_validator_map(manifest, validator_public_keys):
    if not isinstance(validator_public_keys, dict):
        raise V2TrustedRecoveryError("Trusted validator public-key map is required")
    manifest_map = {}
    for identity, encoded in manifest["validators"].items():
        try:
            der = bytes.fromhex(encoded)
        except (TypeError, ValueError) as error:
            raise V2TrustedRecoveryError("Malformed validator key in genesis manifest") from error
        manifest_map[identity] = der
    normalized = {}
    for identity, der in validator_public_keys.items():
        try:
            actual = validator_id_v2(der)
        except (TypeError, ValueError) as error:
            raise V2TrustedRecoveryError("Invalid trusted validator public key") from error
        if identity != actual:
            raise V2TrustedRecoveryError("Trusted validator identity/key mismatch")
        normalized[identity] = der
    if normalized != manifest_map:
        raise V2TrustedRecoveryError(
            "Trusted validator set does not exactly match the pinned genesis manifest"
        )
    return normalized


def verify_trusted_recovery_v2(
    store, *, trusted_genesis_manifest, expected_genesis_hash,
    trusted_validator_public_keys, expected_tip=None,
):
    """Authenticate the stored V2 chain against explicit operator trust inputs.

    The expected genesis hash must come from outside the SQLite database
    (for example, a separately distributed and reviewed configuration).
    This API verifies the single validator set committed in the genesis
    manifest. Validator-set transitions are not supported by this version.
    If expected_tip is supplied, it must be an independently persisted
    checkpoint containing exactly height and block_hash. This detects rollback
    to an older otherwise-valid SQLite snapshot; without it, rollback cannot
    be distinguished from a legitimately shorter chain.
    """
    try:
        validate_genesis_manifest(trusted_genesis_manifest)
        calculated_genesis_hash = genesis_manifest_hash(trusted_genesis_manifest)
    except GenesisManifestError as error:
        raise V2TrustedRecoveryError("Trusted genesis manifest is invalid") from error

    if (not isinstance(expected_genesis_hash, str)
            or calculated_genesis_hash != expected_genesis_hash):
        raise V2TrustedRecoveryError("Genesis manifest does not match the pinned hash")

    validators = _trusted_validator_map(
        trusted_genesis_manifest, trusted_validator_public_keys
    )
    try:
        structural = store.verify_recovery()
        tip = store.get_tip()
    except (V2CommitStoreError, AttributeError) as error:
        raise V2TrustedRecoveryError("Local commit-store integrity validation failed") from error

    if expected_tip is not None:
        if (not isinstance(expected_tip, dict)
                or set(expected_tip) != {"height", "block_hash"}
                or type(expected_tip["height"]) is not int
                or expected_tip["height"] < 0
                or (expected_tip["height"] == 0
                    and expected_tip["block_hash"] is not None)
                or (expected_tip["height"] > 0
                    and (not isinstance(expected_tip["block_hash"], str)
                         or not re.fullmatch(r"[0-9a-f]{64}", expected_tip["block_hash"])))):
            raise V2TrustedRecoveryError("External tip checkpoint is malformed")
        if expected_tip["height"] > tip["height"]:
            raise V2TrustedRecoveryError(
                "Stored tip is behind the external rollback checkpoint"
            )

    height = tip["height"]
    if height == 0:
        return {
            "ok": True, "trusted": True, "height": 0,
            "block_count": 0, "genesis_hash": calculated_genesis_hash,
            "validator_count": len(validators),
            "cryptographic_certificates_verified": True,
            "checkpoint_is_ancestor": expected_tip is not None,
            "checkpoint_height": 0 if expected_tip is not None else None,
            "uncheckpointed_block_count": 0,
            "checkpoint_status": (
                "TIP_MATCHES_EXTERNAL_CHECKPOINT"
                if expected_tip is not None else "NOT_CONFIGURED"
            ),
            "tip_externally_checkpointed": expected_tip is not None,
            "checkpoint_advance_required": False,
            "finalized": False,
        }

    parent_state = genesis_state(trusted_genesis_manifest)
    parent_hash = calculated_genesis_hash
    for expected_height in range(1, height + 1):
        try:
            record = store.get_block(expected_height)
            if record is None:
                raise V2TrustedRecoveryError("A stored block is missing during recovery")
            block = record["block"]
            prevotes = record["prevotes"]
            precommits = record["precommits"]
            if (not isinstance(prevotes, list) or not prevotes
                    or not isinstance(precommits, list) or not precommits):
                raise V2TrustedRecoveryError("Stored vote certificates are missing")
            if any(not isinstance(vote, dict) for vote in prevotes + precommits):
                raise V2TrustedRecoveryError("Stored vote certificate contains malformed entries")
            rounds = {vote.get("round") for vote in prevotes + precommits}
            if len(rounds) != 1 or type(next(iter(rounds))) is not int:
                raise V2TrustedRecoveryError("Stored vote certificates have inconsistent rounds")
            round_number = next(iter(rounds))
            if round_number < 0:
                raise V2TrustedRecoveryError("Stored vote round is invalid")
            round_change_evidence = record.get("round_change_evidence")
            if round_number == 0:
                if round_change_evidence != {}:
                    raise V2TrustedRecoveryError("Round-zero block has unexpected round-change evidence")
            else:
                if (not isinstance(round_change_evidence, dict)
                        or set(round_change_evidence) != {
                            "messages", "lock_proofs_by_validator"
                        }):
                    raise V2TrustedRecoveryError("Persisted round-change evidence is missing or malformed")
                try:
                    verified_round_change = verify_v2_round_change_certificate(
                        round_change_evidence["messages"], validators,
                        height=expected_height, new_round=round_number,
                        lock_proofs_by_validator=round_change_evidence["lock_proofs_by_validator"],
                    )
                    select_locked_proposal_target_v2(
                        verified_round_change,
                        proposed_block_hash=block["block_hash"],
                        parent_hash=parent_hash,
                    )
                except (V2RoundChangeError, V2ProposalSelectionError, KeyError, TypeError) as error:
                    raise V2TrustedRecoveryError(
                        "Persisted round-change safe-value evidence failed verification"
                    ) from error
            candidate = validate_and_stage_block_v2(
                block, prevotes, validators, parent_state,
                expected_height=expected_height,
                expected_parent_hash=parent_hash,
                round_number=round_number,
            )
            verify_precommit_certificate_v2(
                precommits, validators,
                height=expected_height, round_number=round_number,
                block_hash=block["block_hash"], parent_hash=parent_hash,
            )
            recovered_state = record["state"]
            if candidate["candidate_state"] != recovered_state:
                raise V2TrustedRecoveryError(
                    "Re-executed state differs from the stored state"
                )
            calculated_root = state_root_v2(recovered_state)
            if (calculated_root != record["state_root"]
                    or calculated_root != candidate["candidate_state_root"]):
                raise V2TrustedRecoveryError("Recomputed state root mismatch")
            parent_state = recovered_state
            parent_hash = block["block_hash"]
            if (expected_tip is not None
                    and expected_tip["height"] == expected_height
                    and expected_tip["block_hash"] != parent_hash):
                raise V2TrustedRecoveryError(
                    "Stored chain does not extend the external rollback checkpoint"
                )
        except V2TrustedRecoveryError:
            raise
        except (V2PipelineError, V2FinalityEvidenceError, V2ValidationError,
                KeyError, TypeError, ValueError) as error:
            raise V2TrustedRecoveryError(
                "Stored block failed trusted cryptographic recovery"
            ) from error

    if (structural["height"] != height or parent_hash != tip["block_hash"]):
        raise V2TrustedRecoveryError("Verified chain does not match the canonical tip")
    return {
        "ok": True, "trusted": True, "height": height,
        "block_count": height, "genesis_hash": calculated_genesis_hash,
        "tip_hash": parent_hash, "validator_count": len(validators),
        "cryptographic_certificates_verified": True,
        "state_replay_verified": True,
        "checkpoint_is_ancestor": expected_tip is not None,
        "checkpoint_height": (
            expected_tip["height"] if expected_tip is not None else None
        ),
        "uncheckpointed_block_count": (
            height - expected_tip["height"] if expected_tip is not None else None
        ),
        "checkpoint_status": (
            "NOT_CONFIGURED" if expected_tip is None else
            "TIP_MATCHES_EXTERNAL_CHECKPOINT"
            if height == expected_tip["height"] else
            "VERIFIED_EXTENSION_PENDING_EXTERNAL_APPEND"
        ),
        "tip_externally_checkpointed": (
            expected_tip is not None and height == expected_tip["height"]
        ),
        "checkpoint_advance_required": (
            expected_tip is not None and height > expected_tip["height"]
        ),
        "finalized": False,
    }
