# Round Change Evidence — Experimental

Status: **signed evidence verifier only; not a production consensus protocol**.

## Message format
A P-256 signed round-change message binds the MG-CHAIN network, chain ID,
protocol version, height, destination round, validator identity, and a lock
report. A lock report is either null (no lock reported) or an exact tuple of
lock round, block hash, and parent hash. The reported lock round must be below
the destination round.

A distinct-validator certificate is accepted only when every signature and
message target verifies and the fixed validator-set quorum is reached.

## Critical safety boundary
A round-change certificate proves only that a quorum signed reports for a
destination round. It does **not** unlock a validator, select a proposal, prove
that a conflicting block is safe, authorize PREVOTE/PRECOMMIT, commit a block,
or establish finality. The lock state machine remains authoritative and is
changed only by its verified PREVOTE-quorum transition API.

## Not implemented
Network transport, timeout scheduling, proposer selection integration,
round-change anti-equivocation persistence, lock-proof aggregation policy,
nil-vote semantics, proposal validity, canonical commit, and finality remain
unimplemented. Do not expose this module as a public validator service.
