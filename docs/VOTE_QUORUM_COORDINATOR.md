# Durable vote quorum coordinator

`mg_chain_vote_coordinator.py` joins the inbound vote journal with the
existing PRECOMMIT safety gate.

- `add_vote` persists a signature-verified vote and returns the count for the
  exact height, round, phase, block hash, and parent hash.
- Exact retransmissions do not increase the count.
- `make_local_precommit` reloads PREVOTE evidence from durable storage,
  checks the configured quorum, and delegates signing to `PrecommitGate`,
  which persists the validator's lock before signing.
- `get_precommit_certificate` verifies the persisted PRECOMMIT quorum.

The peer runtime can use `VoteCoordinator.add_vote` as its vote handler.
Its authenticated `VOTE_ACK` reports persistence acceptance, duplicate
status, vote count, required quorum, and whether the matching target reached
the numeric quorum threshold.

A quorum count or valid PRECOMMIT certificate is not block finality. The
certificate verifier explicitly returns `finalized: false`. No canonical
commit, fork choice, or public peer connectivity is implemented by this
coordinator. The current runtime remains loopback-only.
