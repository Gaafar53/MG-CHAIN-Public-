# Durable inbound phase-vote journal

`mg_chain_received_votes.py` adds a SQLite WAL/FULL journal for inbound
PREVOTE and PRECOMMIT messages. The peer runtime can be configured with a
`ReceivedVoteStore`; after the authenticated handshake, each relayed vote is
verified against the configured validator set and persisted before the node
returns `VOTE_ACK`.

## Safety properties

- Only signatures from the configured fixed validator set are accepted.
- The database primary key is validator, height, round, and phase.
- An exact retransmission is idempotent.
- A different signed target in an occupied vote slot is rejected.
- SQLite uses WAL, FULL synchronous mode, a busy timeout, and an immediate
  transaction for slot insertion.
- Queries are target-specific and reverify stored signatures before returning
  evidence.
- The authenticated peer identity is tracked separately from the validator
  signing identity; a peer may relay a validator's signed vote without sharing
  the validator's private key.

## Scope and limits

A `VOTE_ACK` means only that this node accepted and durably stored one
signature-verified message. It does not mean a quorum was reached, a block
was committed, or consensus became final. The runtime is still loopback-only.
This journal does not yet aggregate quorum certificates, coordinate rounds,
implement commit/fork choice, or provide public-network security.
