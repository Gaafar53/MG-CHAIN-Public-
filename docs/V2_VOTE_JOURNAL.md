# Protocol V2 Vote Journal — Experimental Boundary

Status: **experimental PREVOTE signing foundation only**. This is not a complete
BFT consensus protocol and does not provide commit or finality.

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

## Deliberately not implemented

- V2 PRECOMMIT signing is explicitly disabled.
- No V2 lock/unlock proof, round-change protocol, quorum certificate, block
  commit, canonical state update, or finality is provided.
- V1 vote signatures and V1 journal records are not accepted as V2 evidence.
- A local SQLite file is not tamper-proof against a device administrator or
  rollback. Production validators need protected key custody and rollback
  detection / externally anchored monotonic state.

## Required next gates

1. Formal review of v2 nil-vote, lock/unlock, and higher-round proof rules.
2. V2 PREVOTE/PRECOMMIT certificate verification and adversarial tests.
3. Crash, corruption, rollback, concurrent-process, and disk-full tests.
4. Independent operators on separate hosts and networks.
5. Full protocol security review before any public testnet.

Passing unit tests demonstrates only these local code properties, not a live
network, independent validator operation, or consensus finality.
