"""Explicit V3 vote collection to guarded local commit orchestration.

This coordinator does not infer consensus from peer ACK messages.
The existing commit store remains the authoritative validation and
atomic persistence boundary.
"""

from mg_chain_received_votes_v3 import V3ReceivedVoteStore
from mg_chain_v3_commit_store import V3SQLiteCommitStore


class V3CommitCoordinatorError(ValueError):
    """Invalid V3 commit-coordinator configuration or request."""


class V3CommitCoordinator:
    def __init__(
        self, *, commit_store, received_vote_store,
        transition_journal, trusted_initial_epoch,
        trusted_initial_validator_public_keys,
        expected_initial_validator_set_hash,
        expected_history_head_hash,
    ):
        if not isinstance(commit_store, V3SQLiteCommitStore):
            raise V3CommitCoordinatorError(
                "commit_store must be a V3SQLiteCommitStore"
            )
        if not isinstance(received_vote_store, V3ReceivedVoteStore):
            raise V3CommitCoordinatorError(
                "received_vote_store must be a V3ReceivedVoteStore"
            )
        if transition_journal is None:
            raise V3CommitCoordinatorError(
                "A trusted V3 transition journal is required"
            )
        if type(trusted_initial_epoch) is not int or trusted_initial_epoch < 0:
            raise V3CommitCoordinatorError(
                "Invalid trusted initial validator epoch"
            )
        if not isinstance(trusted_initial_validator_public_keys, dict):
            raise V3CommitCoordinatorError(
                "Trusted initial validator keys must be a mapping"
            )
        if not isinstance(expected_initial_validator_set_hash, str):
            raise V3CommitCoordinatorError(
                "Expected initial validator-set hash is required"
            )
        if not isinstance(expected_history_head_hash, str):
            raise V3CommitCoordinatorError(
                "Pinned transition history head hash is required"
            )

        self.commit_store = commit_store
        self.received_vote_store = received_vote_store
        self.transition_journal = transition_journal
        self.trusted_initial_epoch = trusted_initial_epoch
        self.trusted_initial_validator_public_keys = dict(
            trusted_initial_validator_public_keys
        )
        self.expected_initial_validator_set_hash = (
            expected_initial_validator_set_hash
        )
        self.expected_history_head_hash = expected_history_head_hash

    def commit_candidate(self, block, *, round_change_messages=None):
        """Collect exact-target votes and request guarded local commit.

        The commit store revalidates execution, validator transitions,
        both phase certificates, round-change evidence, and the current
        chain tip inside its SQLite transaction.
        """
        if not isinstance(block, dict):
            raise V3CommitCoordinatorError("Candidate block must be a mapping")

        height = block.get("height")
        round_number = block.get("round")
        block_hash = block.get("block_hash")
        parent_hash = block.get("parent_hash")

        if type(height) is not int or height < 1:
            raise V3CommitCoordinatorError("Invalid candidate height")
        if type(round_number) is not int or round_number < 0:
            raise V3CommitCoordinatorError("Invalid candidate round")
        if not isinstance(block_hash, str) or not isinstance(parent_hash, str):
            raise V3CommitCoordinatorError("Invalid candidate target hashes")

        try:
            prevote_votes = self.received_vote_store.get_votes(
                height=height,
                round_number=round_number,
                phase="PREVOTE",
                block_hash=block_hash,
                parent_hash=parent_hash,
            )
            precommit_votes = self.received_vote_store.get_votes(
                height=height,
                round_number=round_number,
                phase="PRECOMMIT",
                block_hash=block_hash,
                parent_hash=parent_hash,
            )
        except Exception as error:
            raise V3CommitCoordinatorError(
                "Could not retrieve verified V3 votes for candidate"
            ) from error

        try:
            result = self.commit_store.commit_candidate(
                block,
                transition_journal=self.transition_journal,
                prevote_votes=prevote_votes,
                precommit_votes=precommit_votes,
                round_change_messages=round_change_messages,
                trusted_initial_epoch=self.trusted_initial_epoch,
                trusted_initial_validator_public_keys=(
                    self.trusted_initial_validator_public_keys
                ),
                expected_initial_validator_set_hash=(
                    self.expected_initial_validator_set_hash
                ),
                expected_history_head_hash=self.expected_history_head_hash,
            )
        except Exception:
            raise

        return {
            **result,
            "coordinator": "V3_EXPLICIT_LOCAL_COMMIT",
            "prevote_collected": len(prevote_votes),
            "precommit_collected": len(precommit_votes),
            "finalized": False,
            "public_network": False,
        }
