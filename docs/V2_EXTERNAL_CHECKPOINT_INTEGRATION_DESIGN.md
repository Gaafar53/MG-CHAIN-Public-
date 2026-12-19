# V2 External Tip Checkpoint — Integration Design

**Status: record validation, provider contract/orchestration, signed-envelope verification, and a verifying adapter are implemented; no production provider or node integration exists.**

## Purpose

The optional `expected_tip` input to `verify_trusted_recovery_v2` now treats the external checkpoint as a required ancestor of the locally stored tip. It replays and verifies the full local history from trusted genesis, then checks that the block at the checkpoint height has the exact checkpoint hash. This supports validating a local extension left behind by a crash before external checkpoint advancement. It does not store, authenticate, or advance the checkpoint.

This document defines requirements for a future checkpoint provider and the crash/recovery behavior that must be implemented and tested before the checkpoint is used as an operational trust gate.

## Checkpoint record

A versioned checkpoint record should bind at least:

- `schema_version`: exact supported integer version;
- `chain_id`: the configured chain identifier;
- `genesis_hash`: the independently pinned genesis hash;
- `height`: non-negative integer;
- `block_hash`: null only at height zero; otherwise canonical lowercase 32-byte hex;
- `sequence`: strictly increasing checkpoint-record sequence;
- `previous_record_hash`: hash of the prior accepted checkpoint record, null only for the bootstrap record.

The record must have one canonical serialization before hashing or signing. Unknown fields, duplicate keys, non-canonical encodings, booleans in integer fields, and mismatched chain/genesis identities must be rejected.

The module `mg_chain_checkpoint_record_v2.py` implements strict record-shape validation, canonical JSON parsing (including duplicate-key rejection), SHA-256 record hashing, and successor sequence/link/height checks. These functions validate data only; the hash is not a signature or MAC. The parser requires the exact canonical JSON byte representation. Callers receiving provider records must use this parser and separately verify provider authentication.

The sequence and previous-record link help detect reordering or deletion when the provider retains an authenticated append-only history. They do not independently prevent rollback if the entire provider state can also be restored.

The module `mg_chain_checkpoint_provider_v2.py` now defines a provider protocol and fail-closed advancement orchestration. It requires an authenticated current-record read and an atomic compare-and-append against both the prior sequence and record hash. It permits only the bootstrap record on an empty provider and then exactly one next block height per append. A stale compare-and-append is surfaced as a conflict; provider read/write errors do not fall back to the local database.

The accompanying concurrency tests use an in-memory fake provider strictly as a test double. That fake is neither authenticated nor rollback-resistant and is not a deployable provider. The protocol's `authenticated` method names are contractual requirements; a concrete adapter must use the signed-envelope verifier and guarantee linearizable CAS and rollback protection in a separate failure domain.


The module `mg_chain_checkpoint_auth_v2.py` verifies canonical signed provider envelopes using P-256 ECDSA/SHA-256 and an operator-pinned map of provider public keys. The signature is domain-separated and binds the envelope version, signer key ID, and complete checkpoint record. It rejects duplicate/non-canonical JSON, unpinned signers, key-ID mismatches, malformed signatures, and wrong chain/genesis identity. The private provider key is not generated, stored, or managed by this repository.

A concrete provider adapter should verify the signed envelope with this module and then expose only the verified canonical record bytes through `read_current_authenticated()`. This authenticates who signed a checkpoint; it does not prove that the provider retained the newest history or cannot restore an older signed record. Rollback resistance still requires an independently protected monotonic history and linearizable compare-and-append.


The module `mg_chain_checkpoint_authenticated_adapter_v2.py` now binds the signed-envelope verifier to the provider protocol. Its backend must return signed envelopes on reads and return the signed envelope for the exact record it atomically appends. The adapter verifies every read, converts only a verified record into canonical bytes for the recovery-facing protocol, and verifies the backend's signed append result matches the proposed record. Stale CAS is returned as a conflict; malformed signatures, unknown signers, or a signed-but-different append result fail closed.

The adapter tests use an in-memory signing backend with ephemeral test keys. This proves the interface wiring and signature checks only. It does not provide durable append-only history, an independently administered trust domain, or rollback resistance. A production backend remains a separate, unimplemented integration.




## Provider requirements

A future provider must expose semantics equivalent to:

1. `read_current()`: return the authenticated latest checkpoint and its sequence.
2. `compare_and_append(expected_sequence, expected_record_hash, next_record)`: atomically append only if the current record still equals the caller's expected record.
3. `read_history(from_sequence)`: return authenticated history needed for recovery and audit.

The provider must guarantee linearizable compare-and-append and rollback resistance across the failure domain being protected. A normal file, a second SQLite table, a backup beside the chain database, or two files in the same restorable device snapshot are not independent protection.

Acceptable provider classes require separate evaluation, for example a remotely administered append-only service with strong authentication and independent backups, or a hardware-backed monotonic facility whose anti-rollback guarantees are documented for the target device. A hardware-protected signing key alone is not a monotonic counter. Android Keystore availability by itself must not be treated as proof of rollback-resistant state.

The provider must authenticate callers, restrict who can advance a checkpoint, audit every attempted update, and fail closed on unavailable, stale, malformed, or conflicting state. Secrets and provider credentials must never be stored in the chain database or committed to the repository.

## Advancement protocol requirements

Checkpoint advancement is not a simple write of the newest local tip. It crosses two persistence systems and therefore needs an explicit crash-safe protocol.

Before implementation, define and independently review a protocol that guarantees:

- A proposed checkpoint is a direct, fully verified extension of the current checkpoint, not merely a valid chain from genesis.
- The trusted genesis and validator-key inputs are independently pinned.
- Every block and required certificate between the old checkpoint and proposed tip is verified.
- A checkpoint is advanced with compare-and-append against the exact prior sequence and record hash.
- No caller reports a new trusted tip until the provider confirms the append.
- Concurrent writers cannot overwrite or silently replace one another's checkpoint.
- A provider conflict, unavailable provider, or ambiguous result halts trusted operation; it never triggers an automatic downgrade or alternate-chain selection.

The current `verify_trusted_recovery_v2(expected_tip=...)` verifies that the supplied checkpoint is an ancestor of the database tip, including full block/certificate/state replay from genesis. It rejects a database behind the checkpoint and rejects a chain that diverges at the checkpoint height. A successful result reports `checkpoint_is_ancestor`, `checkpoint_height`, and `uncheckpointed_block_count`. This is evidence for a proposed extension only: a separate provider must still atomically compare-and-append the next authenticated checkpoint record. The verifier does not perform that append.

The verifier's `trusted` field means the local history was cryptographically replayed against the pinned genesis and validator inputs; it does not mean the local tip is externally checkpointed. Consumers must inspect `checkpoint_status` and `tip_externally_checkpointed`. When the status is `VERIFIED_EXTENSION_PENDING_EXTERNAL_APPEND`, the suffix remains uncheckpointed and must not be reported as the externally anchored tip. When no checkpoint is supplied, status is `NOT_CONFIGURED` and anti-rollback protection is absent.

## Crash and recovery cases that must be tested

| Failure point | Required behavior |
|---|---|
| Before local block commit | External checkpoint remains unchanged; no new trusted tip is reported. |
| After local commit but before checkpoint append | Treat the local tip as uncheckpointed and fail closed. Recovery may proceed only through a separately specified, fully verified extension-reconciliation protocol. |
| Checkpoint append succeeds, then process stops | On restart, require the external checkpoint to be an ancestor of the fully verified local history. If the database is behind it or diverges at its height, halt. If it is ahead, treat the suffix as verified but not externally checkpointed until the provider confirms compare-and-append. |
| Compare-and-append reports a sequence/hash conflict | Do not retry against a different tip automatically; fetch authenticated history and stop for explicit reconciliation. |
| Provider is unavailable or returns malformed history | Do not fall back to local `get_tip()` as a trusted result. |
| Database is restored to an older valid snapshot | Exact checkpoint comparison must reject the mismatch. |
| Provider history is restored or truncated | Provider must detect this using a trust anchor outside that provider's rollback domain, or the claimed protection is insufficient. |

## Bootstrap, rotation, and disaster recovery

Bootstrap must be an explicit ceremony that records the selected chain identity and initial trusted tip, verifies it against independently reviewed genesis and validator configuration, and records who authorized it. It must not silently trust whichever local database is present.

Checkpoint-key rotation, provider migration, backup restoration, and disaster recovery need authenticated handover records linking the old and new provider trust anchors. Restoring a provider backup must not silently reset its sequence or accept an older checkpoint.

If the external checkpoint is lost and no authenticated history or independent recovery authority exists, the system must remain untrusted. It must not infer a replacement checkpoint from the local database.

## Required implementation gates

Do not connect checkpoint handling to node startup or describe anti-rollback as operationally active until all of the following exist:

1. A selected provider with documented rollback and availability guarantees.
2. A reviewed canonical record format and authentication/key-rotation scheme.
3. A verified-extension/reconciliation API with a crash-safe state machine.
4. Unit, restart, crash-injection, concurrency, provider-loss, provider-rollback, and database-rollback tests.
5. A fail-closed startup integration test proving that no local-only path can bypass the external checkpoint.
6. Independent security review of the provider and protocol.

## Scope boundary

This change adds a provider-independent record validator, provider protocol/orchestration, signed-envelope verification, a verifying adapter, and contract tests. It adds no concrete provider, provider private key, credentials, network service, startup gate, automatic checkpoint writes, consensus behavior, canonical commit, anti-rollback guarantee, or production finality. MG-CHAIN remains an experimental local prototype.


## Authenticated history backend conformance cases

A concrete backend implementing `read_history_signed()` must pass the adapter contract suite in addition to its own durability and concurrency tests:

- Capability is mandatory; absence of the history method fails closed.
- The response must be an ordered list/tuple of signed envelopes, not an arbitrary mapping or scalar.
- Every envelope must authenticate under the independently pinned provider key set.
- The history must begin with the unique bootstrap record and contain contiguous sequence/height progression with valid predecessor hashes.
- A fresh signed current-tip read must equal the final history entry; an empty history must agree with an uninitialized provider.
- A backend outage, invalid signature, missing tip, unexpected initialized tip, or inconsistent snapshot must fail closed.

These are interface conformance checks only. A malicious backend could still return a self-consistent truncated history with a matching old signed tip. Preventing that requires an independently protected monotonic anchor, append-only retention proof, and independent audit evidence outside the provider's rollback domain.


## Local SQLite reference backend (development/test only)

`mg_chain_checkpoint_sqlite_backend_v2.py` provides a file-backed SQLite reference backend for exercising the signed-envelope adapter end to end. The caller injects an already-created P-256 signing-key object; this module does not generate, serialize, or persist private keys. It stores signed checkpoint envelopes, uses SQLite `BEGIN IMMEDIATE` transactions for compare-and-append, enforces consecutive sequence/height progression, and exposes the complete ordered signed history. Database triggers reject ordinary SQL UPDATE and DELETE operations against checkpoint rows.

This implementation is deliberately **not** an independent anti-rollback provider. The SQLite file, its triggers, and its signing process remain within the same local trust and restore domain. A party able to replace or restore the database file can remove both rows and triggers or restore an older internally consistent history. The signing key being held outside the database file does not by itself provide a monotonic counter or prove that the latest signed record was retained. The backend's local history verification therefore reports `rollback_resistant: false`.

Use this backend only for local development, adapter integration tests, crash/reopen experiments, and interface conformance. Do not connect it as the production recovery trust anchor, do not describe it as anti-rollback protection, and do not use it to authorize public deployment or real-value transactions. A separately administered provider with independently protected monotonic history and audited retention guarantees remains unimplemented.


The SQLite reference-backend tests also exercise two critical boundaries: concurrent compare-and-append calls using the same expected tip must yield exactly one successful append, and restoring a previously copied database file can restore an older but internally valid signed history. The latter is an explicit regression demonstration of why local SQLite triggers and signatures are not an independent anti-rollback anchor.


## Independent witness consistency gate (read-only)

`mg_chain_checkpoint_witness_consistency_v2.py` adds a read-only gate that requires at least two authenticated witness adapters to return the exact same canonical checkpoint record as the candidate recovery anchor. It fails closed on a missing witness, an uninitialized witness, malformed data, an unavailable witness, or any disagreement. All configured witnesses are required to agree; this is intentionally not a majority/quorum rule.

This gate checks cross-witness consistency only. It does not write checkpoints, coordinate multi-provider compare-and-append, prove that witness services have independent administration, or establish monotonic storage. If all witnesses can be rolled back together, or if their authentication keys/trust roots are compromised together, an older record may still be accepted. The result explicitly reports `independent_rollback_resistance_established: false` and `finalized: false`.

Before using witnesses as an anti-rollback control, a separate protocol must define independently administered witness enrollment, key rotation, durable monotonic state, append authorization, multi-witness advancement/reconciliation after partial failures, and independent operational review. The current gate is a fail-closed consistency building block, not an operational security boundary.


## Multi-witness advancement and partial-write reconciliation

`mg_chain_checkpoint_witness_advancement_v2.py` adds a sequential coordinator for already-authenticated witness adapters. Before any write, it requires at least two witnesses, verifies that every witness exposes authenticated read and compare-and-append operations, and confirms that all current tips equal the same expected canonical record. The candidate must be the bootstrap record for an empty set or the exact next sequence and next block height linked to the current record.

The coordinator then attempts compare-and-append in order and stops at the first conflict, invalid response, or ambiguous exception. It does not roll back witnesses that already accepted the candidate and does not automatically retry against a newly observed tip. It performs authenticated read-back reconciliation and reports one of:

- `COMPLETE`: every witness currently exposes the exact candidate;
- `NOT_ADVANCED`: every witness remains at the expected prior record;
- `PARTIAL`: some witnesses expose the candidate and others remain at the prior record;
- `CONFLICT`: at least one witness exposes a different record;
- `UNKNOWN`: at least one witness cannot be read or authenticated.

A successful coordinator result means only that all configured adapters confirmed the same candidate at read-back. It is not a distributed atomic transaction, consensus quorum, proof of independent administration, monotonic-storage guarantee, or finality. If a witness has advanced beyond the candidate, a latest-tip read cannot establish whether it previously accepted the candidate; this is conservatively classified as conflict. The module never reports `finalized` or independent rollback resistance as true.

Tests use mutable in-memory fakes only. Production use still requires independently administered providers, authenticated monotonic history, audited append authorization, key lifecycle controls, and an independently reviewed recovery procedure.


## Witness key authorization policy (configuration-level building block)

`mg_chain_checkpoint_witness_policy_v2.py` validates an operator-supplied policy mapping canonical P-256 public keys to witness identities, activation/revocation checkpoint sequences, and the narrowly scoped `checkpoint_append` permission. It rejects duplicate key IDs, noncanonical/mismatched DER keys, malformed sequence bounds, unsupported permissions, and policies with fewer than two distinct active witness identities. Revocation is effective at the configured sequence (exclusive upper bound); rotation can be represented by overlapping old/new key entries with explicit sequence boundaries.

`authorize_checkpoint_signer_v2()` verifies the signed envelope itself against independently pinned provider public keys, then checks that its signer key is active and authorized at the checkpoint record's sequence. This is a policy-validation building block only: the policy itself is not signed or authenticated by this module and must be supplied through an independently pinned configuration channel. The module does not generate, store, rotate, or revoke private keys; does not prove witness operators are independent; and does not establish rollback resistance, consensus, or finality. Its result explicitly reports `policy_authenticated: false`, `independent_rollback_resistance_established: false`, and `finalized: false`.


## Signed witness-policy history and external head pin (verification-only)

`mg_chain_checkpoint_witness_policy_history_v2.py` adds a signed, hash-linked history format for witness authorization-policy versions. Each record binds the chain ID, genesis hash, monotonically increasing policy sequence, effective checkpoint sequence, canonical policy hash, and predecessor record hash. Records are signed by a policy-authority key that must be pinned independently from the history source. The verifier rejects malformed/noncanonical envelopes, unknown signers, invalid signatures, sequence gaps/reordering, broken predecessor links, backwards effective-sequence movement, and a current policy whose canonical hash differs from the latest signed record.

The history verifier also requires a caller-supplied `trusted_policy_head` (policy sequence and record hash) and requires the retrieved history to end exactly at that pin. This can detect a truncated/rolled-back history **only if** the head pin is obtained and retained in a trust domain independent of the history provider. This module does not authenticate or persist that pin, does not implement a policy-history storage provider, and does not retain full historical policy documents (older records bind their policy hashes). It therefore does not independently establish rollback resistance.

The policy-authority private key lifecycle, policy publication/approval ceremony, independent head-pin distribution, durable append-only history, backup/restore procedure, and multi-party authorization remain unimplemented. Results explicitly report `policy_head_pin_independently_authenticated: false`, `rollback_resistant: false`, and `finalized: false`. This is a verification building block only; do not connect it to node startup or treat it as a production security boundary.


## Threshold governance approvals for witness-policy changes (verification-only)

`mg_chain_checkpoint_policy_governance_v2.py` verifies a threshold of signed approvals for a proposed successor policy-history record. The governance configuration contains a threshold and a set of approver identities, pinned public-key IDs, activation/revocation policy sequences, and the narrow `witness_policy_update` permission. At least two active approvers are required; one public key cannot be registered under multiple identities.

Each canonical approval envelope signs the exact policy sequence, domain-separated proposed record hash, and predecessor record hash. The verifier rejects unknown or inactive signers, duplicate identities/keys, duplicate approvals, stale approvals for another sequence or record, malformed/noncanonical envelopes, invalid signatures, insufficient threshold, and bootstrap records submitted through the update path. Bootstrap governance configuration remains an out-of-band trust decision.

This is a cryptographic threshold-verification building block, not a governance service. The governance policy and pinned public-key set must be provisioned through an independently trusted channel. The verifier cannot establish that approver identities represent independent people or organizations, prevent collusion, manage key custody/rotation, collect approvals, or atomically publish policy history. The result explicitly reports `governance_policy_independently_authenticated: false`, `approver_operator_independence_established: false`, `rollback_resistant: false`, and `finalized: false`. No node-startup integration, public-network activation, consensus, or production finality is added.
