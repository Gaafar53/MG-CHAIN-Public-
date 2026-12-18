# Protocol V2 Vote Journal — Experimental Boundary

Status: **experimental PREVOTE journal plus conservative durable lock foundation**.
This is not a complete BFT consensus protocol and does not provide commit or finality.

## Implemented

- Separate module: `mg_chain_consensus_votes_v2.py`.
- Separate domain: `MG-CHAIN-PHASE-VOTE-v2\\0`.
- Vote payload binds network, chain ID, protocol version 2, height, round,
  phase, block hash, parent hash, and validator identity.
- P-256 public keys are checked against the configured `mgp1-` identities.
- SQLite PREVOTE journal uses WAL, FULL synchronous mode, a transaction, and a
  unique (validator, height, round) slot. A conflicting retry is rejected;
  an exact retry returns the previously persisted signed vote.
- The journal stores public vote evidence only; it never stores private keys.
- A matching V2 PREVOTE quorum can create a durable per-height lock in the same
  SQLite database as the vote journal.
- PREVOTE signing checks that lock inside the same `BEGIN IMMEDIATE` transaction.
  A conflicting block or parent is refused across all later rounds.
- A lock can advance to a later round only for the same block and parent.
- Tests cover lock persistence after restart, conflicting later-round votes,
  duplicate/insufficient quorum evidence, and refusal to unlock for a conflicting
  higher-round proof.

## Deliberately not implemented

- V2 PRECOMMIT signing is explicitly disabled.
- No V2 unlock path, round-change protocol, PRECOMMIT quorum certificate, block
  commit, canonical state update, or finality is provided.
- Conflicting higher-round proof is deliberately rejected. This conservative
  rule protects the local lock but can halt progress if the locked block cannot
  be committed; it is not a liveness-complete BFT protocol.
- V1 vote signatures and V1 journal records are not accepted as V2 evidence.
- A local SQLite file is not tamper-proof against a device administrator or
  rollback. Production validators need protected key custody and rollback
  detection / externally anchored monotonic state.

## Required next gates

1. Formal review of v2 nil-vote, lock/unlock, and higher-round proof rules.
2. A reviewed unlock state machine with valid-round evidence before enabling
   conflicting higher-round votes.
3. V2 PREVOTE/PRECOMMIT certificate verification and adversarial tests.
4. Crash, corruption, rollback, and disk-full tests; concurrent-process tests
   currently cover conflicting PREVOTE signing for one slot.
5. Independent operators on separate hosts and networks.
6. Full protocol security review before any public testnet.

Passing unit tests demonstrates only these local code properties, not a live
network, independent validator operation, or consensus finality.
