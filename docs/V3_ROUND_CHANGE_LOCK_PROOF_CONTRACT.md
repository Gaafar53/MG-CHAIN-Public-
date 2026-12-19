# V3 Round-Change and Lock-Proof Contract

Status: protocol design only. This document does not implement round changes, unlock validators, authorize proposals, commit blocks, or establish finality.

## 1. Version and domain separation

Every V3 round-change report and lock proof must be cryptographically domain-separated from V2 and bind at least: network, chain ID 7737005, protocol version 3, validator-set epoch, validator-set hash, height, destination round, signer identity, and the exact lock statement. A V2 signature, vote, lock proof, or certificate is never valid V3 evidence.

## 2. Signed round-change report

A report identifies one destination round greater than zero and either:

- no lock, explicitly represented as null; or
- one lock tuple containing a non-negative prior round strictly below the destination round, the candidate block hash, and its parent hash.

All fields must have strict schemas and bounded encodings. The signing identity must map to exactly one key in the validator set projected for the report's height. Duplicate identities, duplicate public keys, malformed signatures, stale epochs, wrong set hashes, and mismatched heights or destination rounds are rejected.

## 3. Portable lock proof

Every non-null lock report must carry a complete V3 PREVOTE quorum certificate for exactly the lock's height, lock round, block hash, parent hash, validator-set epoch, and validator-set hash.

The validator making the report must be among the signers of its attached lock proof. The proof must be independently re-verified from raw signed votes; a caller-supplied valid flag, signer count, or prior verification result is not sufficient.

A proof for another height, round, parent, block, epoch, set, network, or protocol is rejected. Missing, extra, duplicate, unknown, or invalid proof entries are rejected.

## 4. Destination-round certificate

A destination-round certificate requires a quorum of distinct active validators, calculated from the exact height-projected validator set. Every report must bind to the same destination height, round, epoch, and set hash.

Each non-null lock must have exactly one corresponding verified portable proof. A null lock must not have a proof entry. The evidence result is descriptive only and must not mutate local consensus state.

## 5. Highest-lock analysis

After all reports and proofs are verified:

- If there are no verified non-null locks, return an explicit NO_VERIFIED_LOCK status. This status alone does not authorize an arbitrary proposal or unlock.
- Find the greatest reported lock round among verified lock proofs.
- If all proofs at that greatest round identify the same block and parent, expose that tuple as the highest-lock evidence.
- If proofs at that greatest round conflict, return an ambiguous/conflicting status and fail closed. Never choose by arrival order, signer order, lexical hash order, or local preference.
- Lower-round locks do not override a higher verified lock.

## 6. Proposal safety is a separate gate

Selecting or accepting a proposal in a later round requires a separately specified and independently reviewed safety rule. The rule must prove that the proposed target is compatible with the highest verified lock evidence and with the protocol's full cross-round locking invariant.

This document intentionally does not define a rule that unlocks a validator, permits a conflicting proposal, or treats absence of a lock report as proof that no lock exists. Those semantics require a complete protocol proof and adversarial review before implementation.

## 7. Persistence and replay requirements

Before any future commit path consumes round-change evidence, it must persist the raw reports and raw lock proofs alongside the block certificate. Trusted restart recovery must re-verify them against the trusted validator-set history and an independently supplied transition-history head pin.

Crash recovery must never reconstruct a weaker lock state from summary fields. Missing evidence, unknown protocol versions, unavailable trusted pins, or inconsistent replay must stop recovery rather than fall back to V2.

## 8. Required tests before implementation approval

- valid signed V3 reports with and without locks;
- wrong chain, protocol, epoch, set hash, height, and destination round;
- duplicate signer, unknown signer, duplicate public key, malformed or replayed signature;
- lock round not below destination round;
- missing, extra, malformed, invalid, or target-mismatched lock proof;
- reporter absent from its own lock proof;
- insufficient destination-round quorum;
- two distinct highest-round lock targets produce an ambiguous fail-closed result;
- lower-round conflicting evidence does not override a unique higher-round lock;
- missing, divergent, or tampered transition history fails against the external history pin;
- restart replay preserves the exact raw evidence and resulting lock analysis;
- property-based and adversarial review of cross-round safety before any proposal-selection implementation.

## 9. Release gate

Until the full cross-round safety rule is formally specified, reviewed, implemented, and tested, V3 round-change evidence must remain evidence-only. No validator unlock, proposal-selection authorization, canonical commit, or finality claim is permitted.