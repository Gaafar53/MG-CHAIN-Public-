# Durable Peer-Sync Candidate Journal

The `PeerSyncJournal` adds crash-safe persistence for block batches that have
already passed local MG-CHAIN batch validation.

## Write path

- Accepts raw batch entries plus the caller's trusted parent state/hash and
  validator public-key configuration.
- Re-runs the full bounded batch validator before writing.
- Computes a deterministic batch identifier from the parent anchor and entries.
- Writes the batch and resulting state in one SQLite transaction using WAL,
  FULL synchronous mode, and `BEGIN IMMEDIATE`.
- Identical retries are idempotent. Conflicting stored content fails closed.

## Authenticated peer integration

`fetch_validate_and_journal_peer_batch` connects the authenticated peer transport
with local batch validation and this journal. It persists only after transport
authentication and local signature/quorum/state checks succeed. Its result
reports `persisted_as_candidates=true`, while `committed=false` and
`finalized=false`. The journal revalidates the batch before making it available
after restart. Invalid batches are rejected before any journal row is written.

## Recovery path

After restart, `reverify_batch` requires the trusted parent hash and state,
then re-runs signature/quorum checks and deterministic state execution. It
compares the recomputed result with the stored end height, block hash, and
state before returning a usable candidate result.

## Non-goals and safety boundary

This journal is a durable candidate cache, not a canonical chain database.
It does not select among forks, advance a canonical tip, commit blocks, or
establish finality. A batch can be persisted and later rejected if the trusted
validator configuration or parent state is no longer valid.

The current consensus implementation still labels PRECOMMIT certificate
verification as evidence-only and `finalized=False`. A production commit
manager must wait for a complete, independently reviewed cross-round locking,
proposal-selection, finality, and recovery protocol.
