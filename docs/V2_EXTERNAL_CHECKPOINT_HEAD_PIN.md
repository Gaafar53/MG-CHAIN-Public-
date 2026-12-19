# V2 External Checkpoint Head Pin

**Status: verifier implemented as a caller-supplied trust-anchor check; no independent pin store or production provider is implemented.**

## Purpose

The signed SQLite reference backend can be restored from an older, internally valid snapshot. Its signatures and hash-linked history remain valid after such a restore, because the signer key and old signed records are still valid. A complete-history read alone cannot know that a newer record once existed.

The new verifier checks the provider adapter's complete authenticated history from bootstrap against a separately supplied head pin containing chain_id, genesis_hash, sequence, and record_hash. It requires exactly sequence + 1 records and requires the final canonical record hash to equal the pinned hash. It fails closed on malformed pins, wrong chain/genesis, truncated or extended history, provider errors, and head mismatch.

## Trust boundary

The pin is useful against rollback only if it is retained outside the provider's rollback/failure domain. Keeping the pin in the same SQLite database, on the same device snapshot, or in the same restorable backup does not create independent protection. The verifier does not authenticate the pin's source, persist it, replicate it, or prove that its storage is monotonic.

The result deliberately reports pin_provenance_independently_authenticated=false, rollback_resistant=false, and finalized=false.

A future deployment must choose and independently review a pin custody mechanism, including provisioning, updates after successful compare-and-append, concurrency/CAS semantics, key rotation, backup/restore, and disaster recovery. Candidate mechanisms must be evaluated on documented rollback guarantees; a signing key in a hardware keystore is not by itself a monotonic counter.

## Test evidence

Tests use the real file-backed SQLite signed-checkpoint backend and authenticated adapter with deterministic test-only P-256 keys. They prove that an older, valid SQLite snapshot is rejected when compared with a newer pin supplied outside that restored database. They do not prove the pin itself is safely retained in a real independent trust domain.
