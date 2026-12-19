# V2 Signed Witness Journal Reference Backend

**Status: local SQLite reference backend for tests only. It is not an independent witness service and is not rollback-resistant.**

## Implemented

`mg_chain_witness_journal_v2.py` adds `SQLiteWitnessJournalV2`, a one-witness append-only journal model:

- Each entry binds the witness identity, chain ID, genesis hash, journal sequence, checkpoint-pin sequence, checkpoint record hash, and previous entry hash.
- Entries are signed with Ed25519. The caller supplies the private-key object; the key is never written to the SQLite database.
- The entry hash commits to the canonical entry and its signature.
- `BEGIN IMMEDIATE` plus expected-sequence / expected-head-hash checks serialize competing append attempts and reject stale compare-and-append operations.
- Reads verify the complete sequence, identity, chain binding, hash links, signatures, and entry hashes.
- A caller-retained external head anchor can detect that a restored local database is older than the retained anchor.

## Test coverage

The tests cover bootstrap, a contiguous successor, sequence gaps, stale writes, two clients racing from the same expected head, valid external-anchor comparison, restoration of an older SQLite snapshot, signature tampering, entry-hash tampering, strict anchor schema, and ensuring the private key is not stored in the database.

## Critical trust boundaries

SQLite snapshots and backups can be restored. This implementation cannot prevent an administrator or device owner from rolling back its own database. The stale-restore test succeeds only because the expected head anchor is retained separately by the test and supplied to the verifier.

The anchor returned by `current_anchor()` is **not authenticated or protected by this module**. A real deployment would need an independently authenticated custody path for that anchor, independent witness administration, documented durable monotonic state, and a recovery process for partial witness advancement.

The module does not:
- operate a remote service or communicate over a network;
- provide hardware monotonic counters or trusted execution;
- authenticate who controls the supplied Ed25519 public key;
- establish independent administration or failure domains;
- implement a 3-of-4 distributed witness protocol;
- protect the caller's external anchor from replacement or rollback;
- provide consensus, validator activation, chain finality, or production readiness.

Every result intentionally keeps `rollback_resistant: false` and `finalized: false`. Do not connect this reference backend to node startup or treat its SQLite file as an independent trust anchor.

## Next engineering gate

Build a separate quorum coordinator that collects independently authenticated signed receipts from distinct witness identities, validates the 3-of-4 agreement, and handles partial advancement without rolling any witness back. Before connecting real providers, obtain documented evidence for independent operator control, persistent monotonic behavior, backup/restore guarantees, key lifecycle, and auditability.
