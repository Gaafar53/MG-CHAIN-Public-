# MG-CHAIN Commit and Finality Gap Analysis

**Status: engineering analysis only — no commit/finality implementation is claimed.**

## Verified implementation boundary

The current pipeline validates a block envelope, verifies the existing single-target vote certificate, executes deterministic state transitions, and returns a staged candidate. The candidate journal persists and revalidates candidate data. Neither operation advances a canonical chain tip.

The existing certificate format is not the complete PREVOTE/PRECOMMIT protocol. The phase-vote, locking, and round-change modules are experimental local foundations; they do not yet establish a distributed BFT state machine or a safe cross-round commit rule.

## Required commit contract

A future commit implementation must not expose a public `commit(block)` operation that trusts caller-supplied booleans or a previously stored candidate record. It must independently verify all required evidence against the validator set and parent state anchored for that height.

A commit attempt must establish, in order:

1. The block is the exact next height and extends the currently committed parent hash.
2. The proposal, protocol version, chain ID, proposer, and canonical block hash are valid.
3. The required PREVOTE and PRECOMMIT evidence is valid for the same chain, height, round, block hash, and parent hash.
4. The lock/round-change rules prove that the precommit quorum is safe under the selected protocol.
5. Deterministic execution from the committed parent state succeeds and produces the expected state root.
6. No different block is already committed at that height.

The current code does not yet satisfy this complete contract. In particular, the complete safe cross-round proof rules and distributed quorum collection are not implemented.

## Current PRECOMMIT implementation boundary

The repository currently contains two distinct experimental vote paths that must not be conflated:

- The legacy phase-vote coordinator can aggregate persisted PREVOTE/PRECOMMIT messages, verify a PRECOMMIT certificate, and request a local PRECOMMIT after its local gate and durable lock checks. Its result explicitly reports `finalized: false`; it does not write a canonical block or advance the chain tip.
- The protocol-v2 journal supports durable PREVOTE signing and PREVOTE-quorum locks. Its `sign_precommit` entry point is deliberately disabled until reviewed v2 lock/unlock rules exist.

These paths are not yet one interoperable, versioned consensus state machine. A v1 PRECOMMIT certificate must not be treated as v2 finality, and the presence of a verified v2 PREVOTE quorum does not authorize a v2 PRECOMMIT. Any future integration must bind every vote, proof, proposal, and commit record to one explicit protocol version and validator configuration, with cross-version rejection tests.

## Atomic persistence requirements

A future canonical store should use a single database transaction to write:
- the canonical block record and its parent link;
- the verified commit certificate and protocol metadata;
- the resulting state snapshot or deterministic state changes;
- the resulting state root;
- the canonical tip height and hash.

The transaction must enforce a unique canonical height and compare-and-swap the expected prior tip. A failure at any step must roll back every write. Repeating the same commit must be idempotent; attempting a different hash at an already committed height must fail closed.

SQLite WAL and FULL synchronous settings alone do not prove this contract. The database transaction, uniqueness constraints, parent-tip check, and recovery invariants must be tested together.

## Restart and rollback requirements

After restart, the node must reconstruct its canonical tip from committed records, verify contiguous heights and parent links, and revalidate the stored certificate and state root under the correct historical validator configuration. A candidate record must never be promoted to canonical merely because it exists in the candidate table.

Local database integrity checks do not protect against an administrator restoring an older database or replacing both a database and its local metadata. Production anti-rollback needs a separately protected monotonic checkpoint or an explicitly reviewed external trust anchor. This remains an open design requirement.

## Minimum adversarial test matrix

Before considering a canonical commit path:
- commit a valid block once, then repeat the identical commit;
- reject a conflicting block hash at the same height;
- reject a block with the wrong parent or skipped height;
- reject insufficient, duplicate, replayed, wrong-phase, wrong-round, or wrong-validator votes;
- reject a certificate whose signers do not satisfy the lock and round-change rules;
- simulate a crash before, during, and after the database transaction;
- reopen the database and verify tip, parent links, certificate, and state root;
- corrupt or truncate each persisted record and fail closed;
- restore an older database snapshot and detect rollback using the external checkpoint design;
- run independent validator processes through partitions, delayed/reordered messages, restarts, and conflicting proposals.

## Release gate

Do not enable public networking, public token transfers, or describe MG-CHAIN as a live decentralized chain until the protocol state machine, safe round-change rules, atomic canonical commit, restart/rollback protection, and adversarial independent-validator tests have been implemented and independently reviewed.

This document records the current engineering boundary; it does not change runtime behavior or confer production readiness.
