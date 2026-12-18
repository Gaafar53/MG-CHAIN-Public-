"""Experimental durable vote aggregation and local PRECOMMIT coordination.

This service joins verified inbound vote persistence with the existing
conservative PRECOMMIT gate. It verifies certificates but never commits or
finalizes blocks.
"""
from mg_chain_consensus_votes import (
    PhaseVoteError, PrecommitGate, verify_precommit_certificate,
)
from mg_chain_received_votes import ReceivedVoteStore


class VoteCoordinatorError(ValueError):
    """Invalid target, missing quorum, or unsafe local signing request."""


class VoteCoordinator:
    def __init__(self, *, received_vote_store, local_journal, lock_store):
        if not isinstance(received_vote_store, ReceivedVoteStore):
            raise VoteCoordinatorError("A durable ReceivedVoteStore is required")
        self.store = received_vote_store
        self.validator_set = received_vote_store.validator_set
        self.local_journal = local_journal
        self.lock_store = lock_store

    def add_vote(self, vote, *, authenticated_peer_id=None):
        """Persist one verified vote and report target-specific quorum state."""
        try:
            saved = self.store.add_vote(
                vote, authenticated_peer_id=authenticated_peer_id)
        except Exception as error:
            raise VoteCoordinatorError("Inbound vote was rejected") from error
        target = {
            "height": vote["height"],
            "round_number": vote["round"],
            "phase": vote["phase"],
            "block_hash": vote["block_hash"],
            "parent_hash": vote["parent_hash"],
        }
        votes = self.store.get_votes(**target)
        quorum = len(votes) >= self.validator_set.quorum
        result = {
            "accepted": True,
            "duplicate": saved["duplicate"],
            "phase": vote["phase"],
            "height": vote["height"],
            "round": vote["round"],
            "vote_count": len(votes),
            "quorum_required": self.validator_set.quorum,
            "quorum_reached": quorum,
            "finalized": False,
        }
        if vote["phase"] == "PRECOMMIT" and quorum:
            try:
                certificate = verify_precommit_certificate(
                    votes, self.validator_set,
                    height=vote["height"], round_number=vote["round"],
                    block_hash=vote["block_hash"], parent_hash=vote["parent_hash"],
                )
            except Exception as error:
                raise VoteCoordinatorError("Stored PRECOMMIT quorum failed verification") from error
            result["certificate"] = certificate
        return result

    def make_local_precommit(self, signing_key, *, height, round_number,
                             block_hash, parent_hash):
        """Sign locally only after persisted PREVOTE quorum and durable lock."""
        evidence = self.store.get_votes(
            height=height, round_number=round_number, phase="PREVOTE",
            block_hash=block_hash, parent_hash=parent_hash,
        )
        gate = PrecommitGate(
            self.validator_set, self.local_journal,
            height=height, round_number=round_number,
            block_hash=block_hash, parent_hash=parent_hash,
            lock_store=self.lock_store,
        )
        try:
            for vote in evidence:
                gate.add_prevote(vote)
            if gate.prevote_count < self.validator_set.quorum:
                raise VoteCoordinatorError("Persisted PREVOTE quorum not reached")
            precommit = gate.make_precommit(signing_key)
            self.store.add_vote(precommit)
            return {
                "precommit": precommit,
                "prevote_count": gate.prevote_count,
                "lock": self.lock_store.get_lock(height),
                "finalized": False,
            }
        except VoteCoordinatorError:
            raise
        except Exception as error:
            raise VoteCoordinatorError("Local PRECOMMIT was refused") from error

    def get_precommit_certificate(self, *, height, round_number,
                                   block_hash, parent_hash):
        votes = self.store.get_votes(
            height=height, round_number=round_number, phase="PRECOMMIT",
            block_hash=block_hash, parent_hash=parent_hash,
        )
        return verify_precommit_certificate(
            votes, self.validator_set, height=height,
            round_number=round_number, block_hash=block_hash,
            parent_hash=parent_hash,
        )
