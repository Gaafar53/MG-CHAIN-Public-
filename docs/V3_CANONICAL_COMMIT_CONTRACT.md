# V3 Canonical Commit Contract

Status: design gate only. This document does not enable block commits, validator activation, public networking, or finality.

## 1. Current implementation boundary

V3 currently verifies signed phase-vote evidence against a validator-set projection derived from a transition journal and an externally supplied history-head pin. The result is evidence-only. It does not implement a V3 lock state machine, a safe cross-round proof, canonical block execution, an atomic canonical store, or trusted restart recovery.

The V2 commit store is not a drop-in V3 backend: its vote format, validator identity, lock evidence, and validator configuration are protocol-version-specific. V2 certificates must never be accepted as V3 commit evidence.

## 2. Required inputs for a future V3 commit attempt

A commit attempt must receive explicit, independently validated inputs:

- the exact candidate block and parent state;
- expected next height and committed parent hash;
- protocol version 3 and chain ID 7737005;
- a trusted initial validator epoch and public-key set;
- an independently obtained expected V3 transition-history head hash;
- the complete signed PREVOTE, PRECOMMIT, and (when round > 0) round-change/lock evidence;
- the deterministic execution result and expected state root.

Caller-provided booleans such as valid, quorum_reached, committed, or finalized are never authorization.

## 3. Validation order

1. Validate strict schemas, bounds, canonical hashes, chain ID, and protocol version.
2. Verify the transition journal from its trusted initial epoch/set and require an externally pinned history head.
3. Project the validator set for the candidate height and bind every vote to that epoch and set hash.
4. Verify proposal identity, next height, parent hash, and canonical block hash.
5. Verify distinct-signer PREVOTE and PRECOMMIT quorums for the same height, round, block, parent, epoch, and set hash.
6. For non-zero rounds, independently verify the complete signed round-change proof and lock-selection rule. Reject incomplete or conflicting lock evidence.
7. Execute deterministically from the currently committed parent state and recompute the state root.
8. In one database transaction, enforce compare-and-swap on the expected tip and write the canonical block, certificates, transition-history anchor, resulting state, state root, and new tip.
9. Re-open and re-verify the persisted chain before reporting local commit acceptance.

No step may infer finality solely from a quorum-shaped list or from the existence of a staged candidate.

## 4. Atomic persistence invariants

- A unique canonical height and unique block hash are enforced by database constraints.
- The new block must extend the exact current tip; skipped heights and alternate parents fail closed.
- The tip update and all block/state/evidence writes occur in one transaction.
- Repeating the identical commit is idempotent.
- A different block at an already committed height is rejected.
- Any injected failure before transaction completion leaves the prior tip and state unchanged.
- Startup verifies contiguous heights, parent links, canonical block hashes, certificates, state roots, and the trusted transition-history anchor.
- A local database snapshot or local metadata file is not an independent anti-rollback anchor.

## 5. Required adversarial tests

- valid round-zero commit and identical retry;
- conflicting block at an already committed height;
- wrong chain, protocol version, epoch, validator-set hash, parent, height, or state root;
- insufficient, duplicate, unknown, malformed, replayed, wrong-phase, wrong-round, or wrong-target votes;
- PREVOTE/PRECOMMIT evidence from different targets;
- non-zero round without complete round-change evidence;
- invalid lock proof, conflicting lock proofs, and unsafe proposal selection;
- transition journal missing, divergent, tampered, or not matching the external history pin;
- crash/fault injection at each persistence boundary;
- restart and full replay from the last trusted checkpoint;
- older database snapshot presented against an independently retained checkpoint;
- independent OS processes with delayed, reordered, duplicated, and partitioned messages.

## 6. Explicit non-goals for the first implementation

The first V3 commit implementation must remain local-only and test-only. It must not expose a public P2P listener, public RPC, token transfer service, production validator launcher, or claim of decentralized finality. It must not silently fall back to V2 semantics.

## 7. Release gate

Do not describe V3 as committed/finalized or MG-CHAIN as a live decentralized network until the full validation order, safe cross-round proof rules, atomic canonical store, restart/rollback design, multi-process adversarial tests, and independent protocol/security review have passed.