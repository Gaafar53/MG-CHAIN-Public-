# MG-CHAIN Consensus Protocol — Design Specification

> **Status: SPECIFICATION ONLY — NOT IMPLEMENTED — NOT PRODUCTION READY**
>
> This document proposes a design for a future consensus state machine. It does not claim that MG-CHAIN currently has multi-node consensus, block commitment, finality, peer-to-peer networking, or a public mainnet.

## 1. Scope and current implementation boundary

The current code can verify P-256 signatures in a vote certificate for one configured validator set, check a quorum threshold, validate block envelopes, execute candidate state transitions, and persist/revalidate candidate records.

The current certificate format is evidence for one target (chain_id, height, round, block_hash, parent_hash). It has no phase field and is **not** a Tendermint-style prevote/precommit protocol. A verified certificate or recovered candidate is not a committed or finalized block.

This specification describes a future protocol. Implementation must follow separate reviewed changes and tests.

## 2. Version-one assumptions

- Chain identity: MG-CHAIN, chain ID 7737005.
- Validator membership is fixed for protocol version 1. Dynamic validator-set changes are out of scope.
- The validator set must contain N = 3f + 1 validators for an integer f >= 1; the protocol quorum is 2f + 1.
- For example, four validators tolerate at most one Byzantine validator and require three matching votes in each required phase.
- The implementation must reject unsupported validator-set sizes rather than silently applying assumptions that do not hold.
- Each validator is independently operated and controls its own signing key. Multiple identities controlled by one operator do not provide independent fault tolerance.

The existing helper computes floor(2N/3) + 1. The future consensus implementation must explicitly enforce the version-one N = 3f + 1 rule and test quorum calculations. Do not treat the existing certificate helper as the complete protocol.

## 3. Proposed height/round state machine

For each height, validators progress through rounds. Each round has a deterministic proposer and these conceptual phases:

1. **PROPOSAL** — the proposer broadcasts a candidate block and its parent reference.
2. **PREVOTE** — validators independently validate the proposal and vote for its block hash or for nil.
3. **PRECOMMIT** — a validator precommits only after observing the required valid prevote quorum and satisfying the locking rules.
4. **COMMIT** — a block becomes eligible for finalization only after a valid precommit quorum for the same height, round, and block hash, and after deterministic state execution succeeds.

A nil vote advances protocol progress without selecting a block. Timeouts and round changes must be specified so a stalled proposer does not permanently halt progress.

The phase-vote journal, local PREVOTE quorum gate, and PRECOMMIT certificate verifier exist as experimental single-process foundations. PRECOMMIT signing now requires a durable lock-store transition from the exact matching PREVOTE quorum before a signature is returned; a failed signing attempt leaves the lock intact. They do not provide network-wide message collection or formal lock/unlock behavior.

## 4. Vote message and signing domain

The future signed vote must bind, at minimum:

- protocol/network identifier and chain ID;
- protocol version;
- height and round;
- phase (PREVOTE or PRECOMMIT);
- block hash (or an explicitly encoded nil target);
- parent hash;
- validator identity;
- a domain separator unique to MG-CHAIN consensus.

Encoding must be canonical, bounded, deterministic, and unambiguous. Signatures from one phase, chain, height, round, or protocol version must not be replayable in another. The experimental phase-vote payload now binds network, chain ID, protocol version, height, round, phase, block hash, parent hash, validator identity, and a domain separator. A separate verifier can validate a same-target PRECOMMIT quorum without treating it as a finalized block.

## 5. Proposer selection

Version one should use deterministic round-robin proposer selection over the fixed, canonically ordered validator set. Every honest validator must derive the same proposer for a given height and round. Weighted selection is deferred.

The version-one foundation module now orders validator IDs lexicographically and selects index ((height - 1) + round) modulo N. Height must be a positive integer and round a non-negative integer. This is deterministic proposer scheduling only; it does not establish proposal validity or consensus. Handling of missing proposers and protocol-level round changes remains unimplemented and must be specified and tested.

## 6. Safety and locking requirements

The implementation must preserve these invariants:

- A validator signs at most one vote for a given (chain_id, height, round, phase).
- A validator must never precommit conflicting blocks for the same height.
- A validator that has locked a block may change its vote only under a formally specified higher-round proof/locking rule.
- A block is not finalized from proposal or prevote evidence alone.
- Finalization requires a quorum of valid precommits for the same target and successful deterministic execution against the expected parent state.
- The canonical tip and state root advance atomically, exactly once, after finalization evidence is verified.
- Duplicate, delayed, reordered, malformed, and replayed messages must not violate these invariants.

The precise lock/unlock proof rules and round-transition conditions remain unimplemented and require design review. The PRECOMMIT certificate verifier checks signature quorum and common target only; it is not a substitute for those rules and does not finalize a block.

## 6A. Proposed locking and round-change rules (design; not implemented)

This section is a protocol design constraint, not executable consensus behavior.
It must be reviewed and translated into an independently tested state machine
before validators are allowed to sign production votes.

### Lock state

For each height, a validator persists:
- locked block hash and parent hash, or no lock;
- locked round, or none;
- the highest round for which it has accepted a valid proposal;
- verified prevote/precommit evidence needed to justify state transitions.

A lock is created only after the validator verifies a quorum of matching
non-nil PREVOTE messages for one exact (chain, height, round, block, parent)
target. Merely seeing a proposal, one vote, or a PRECOMMIT message is not
sufficient.

### Unlock rule

A validator that is locked on block A at round R must not prevote a conflicting
block B merely because a new round begins. It may consider B only when the
new proposal carries a verifiable higher-round proof: a quorum of matching
PREVOTE messages for B at a round R2 greater than R, for the same height and
parent, with each signer authenticated against the validator set anchored for
that height.

The validator verifies the complete proof before changing its lock or signing
a vote for B. The proof's round, target, validator identities, signatures,
and quorum must all match. Missing, malformed, stale, duplicate, or conflicting
proof entries cause rejection. A timeout or round-change message alone never
unlocks a validator.

If no qualifying higher-round proof exists, the validator retains its lock and
must not sign a conflicting PREVOTE or PRECOMMIT. This conservative rule can
reduce liveness; safety takes priority until a fully reviewed protocol defines
all nil-vote and valid-round transitions.

### Round-change evidence

A round-change message must be signed and bind the network, chain ID, protocol
version, height, destination round, validator identity, and the sender's
reported lock (block hash, parent hash, lock round, or an explicit no-lock
value). Any attached higher-round prevote proof must be independently verified.
A quorum of round-change messages may justify attempting a new proposal, but
does not itself prove that a conflicting block is safe to vote for.

### Required safety tests before implementation

- locked validator rejects a conflicting proposal without a higher-round proof;
- valid higher-round proof permits only the specifically proven target;
- proof with wrong height, parent, round, phase, or chain is rejected;
- duplicate validator evidence cannot inflate quorum;
- invalid signatures and unknown validators are rejected;
- stale or incomplete proofs do not unlock;
- restart restores the exact lock and refuses conflicting votes;
- concurrent requests cannot produce conflicting signatures;
- timeout/round-change without proof never clears a lock;
- partitioned validators cannot finalize without a matching quorum.

No implementation may claim full BFT safety or liveness until these rules,
nil-vote handling, timeout semantics, proposer behavior, and crash-safe state
transitions are implemented and reviewed together.

## 7. Persistent anti-equivocation

Before broadcasting a signed vote, a validator must durably record the vote intent and the exact signing target in protected local storage. On restart, it must refuse to sign a conflicting vote for the same height/round/phase.

The storage design must address atomic writes, corruption detection, rollback/restore of old database snapshots, concurrent signing requests, and crash points before and after signing. A normal candidate journal is not automatically an anti-equivocation journal.

Private keys must never be written to the consensus database, logs, telemetry, or network messages. Signing occurs locally; only public keys and signatures are shared.

## 8. State execution and finalization

A proposed commit pipeline is:

1. authenticate and bound incoming messages;
2. validate proposal, parent, height, and round;
3. collect and verify phase-specific votes;
4. enforce locking and quorum rules;
5. verify the precommit commit certificate;
6. execute the block deterministically against the expected parent state;
7. verify the resulting state root;
8. atomically persist the finalized block, certificate, state, and canonical-tip update.

Any failure before the atomic commit leaves the canonical state unchanged. Recovery must revalidate the stored commit certificate and deterministic execution before treating a block as finalized.

## 9. Liveness, timeouts, and network partitions

The protocol must define bounded proposal, prevote, and precommit timeouts; timeout growth across rounds; round-change messages; and behavior when the proposer is unavailable.

Safety takes priority during network partitions: nodes that cannot establish the required quorum must not finalize. Liveness may resume after communication is restored, assuming the stated synchrony and Byzantine-fault assumptions hold. The protocol must not claim unconditional liveness in an asynchronous network.

## 10. Validator membership and key operations

Version one uses a fixed validator set anchored by trusted configuration. Membership changes, key rotation, validator removal, and recovery from compromised keys require a separately specified governance and transition mechanism and are not enabled by this document.

Public-key configuration must be authenticated and versioned. Operators need documented secure key generation, backup, access control, and revocation procedures. Never publish private keys or seed material.

## 11. Networking and operational requirements

A complete network implementation still needs authenticated peer discovery/transport, message framing and size limits, replay protection, rate limits, peer scoring or abuse controls, synchronization, snapshot/state verification, and safe bootstrap configuration.

A public endpoint or a GitHub repository alone does not create a live blockchain network. Do not expose unaudited consensus services to the public internet.

## 12. Required test plan before implementation is considered complete

At minimum, test with four independently running validator processes and separate persistent data directories:

- normal proposal through finalization at multiple heights;
- one unavailable or Byzantine validator while quorum remains;
- insufficient quorum and network partition: no finalization;
- conflicting proposals and conflicting votes;
- duplicate, delayed, reordered, malformed, and replayed messages;
- proposer failure and multiple round changes;
- lock preservation and valid higher-round unlock proof;
- crash/restart before and after vote persistence, signing, certificate receipt, and commit;
- database corruption and rollback attempts;
- deterministic execution and state-root agreement across nodes;
- duplicate commit delivery and idempotent recovery;
- key mismatch, revoked/unknown validator, and protocol-version mismatch.

Tests must assert both positive outcomes and that invalid scenarios never advance the canonical tip.

## 13. Security review checklist

Before any public-network claim, review Byzantine assumptions, validator independence, anti-equivocation durability, database rollback, key compromise, replay/domain separation, denial-of-service limits, peer authentication, partition behavior, deterministic execution, upgrade compatibility, and recovery procedures. An external security review is required before handling real value.

## 14. Acceptance criteria and status

This specification is ready for implementation planning only when the locking rules, round-change proofs, message encoding, and timeout rules are fully defined and reviewed.

The implementation is not complete until the protocol passes the multi-process fault-injection test plan, canonical commits are atomic and recoverable, and independent operators can run validators.

### 14B. Restart-persistence regression coverage

The V2 journal test suite now includes explicit restart regressions for two safety properties: a validator cannot sign a conflicting PREVOTE in an already-used height/round slot after reopening the journal, and a persisted height lock continues to reject a conflicting higher-round PREVOTE after reopening. These tests exercise durable local journal behavior only; they do not establish distributed consensus, unlock safety, or block finality.

### 14A. Integration gap found during code review

The current lock store can replace a lock with a conflicting target when it receives a strictly higher-round PREVOTE quorum for the same height and parent. Separately, the round manager verifies and records a destination-round certificate but deliberately does not alter the lock. There is not yet a single protocol transition that validates the round-change certificate, evaluates all reported locks, selects the safe proposal target, and authorizes a higher-round PREVOTE under one reviewed rule.

Consequently, the presence of both modules must not be interpreted as a complete unlock protocol. A future implementation must define how the highest valid lock report in the round-change quorum constrains proposal selection, what proof accompanies a conflicting proposal, and how every validator independently checks that proof before voting. Tests must cover mixed lock reports, missing lock reports, equal and conflicting highest-round locks, stale certificates, and attempts to bypass the round manager by calling the lock store directly. Until those rules are specified and reviewed, keep the conservative no-unlock behavior and do not wire this into a public validator.

**Current status: PARTIAL FOUNDATIONS ONLY.** The repository contains a fixed-validator-set validator and deterministic round-robin proposer-selection helper in mg_chain_consensus.py. Phase-specific signed PREVOTE/PRECOMMIT messages, a durable conservative anti-equivocation journal, and a local PRECOMMIT gate requiring a matching PREVOTE quorum are implemented as experimental foundations. The local experimental lock state machine and signed round-change evidence verifier are now present. Formal distributed lock/unlock proofs, timeout handling, network quorum collection, round-change anti-equivocation persistence, P2P networking, canonical commits, and finality remain unimplemented. The helper modules are not a consensus protocol. The lock store accepts only verified PREVOTE-quorum transitions; the signed round-change certificate proves only a destination-round quorum and never unlocks a validator. MG-CHAIN is not hereby declared a production network or public mainnet.
