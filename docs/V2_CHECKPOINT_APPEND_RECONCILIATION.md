# V2 checkpoint append-outcome reconciliation

**Status: implemented as an adapter helper and covered by test-double tests. This is not a production provider or rollback-resistance guarantee.**

## Purpose

A compare-and-append request can succeed at the provider while its response is lost before the caller receives it. Blindly retrying is unsafe: the provider may have advanced, or another writer may have won the compare-and-append race.

`V2AuthenticatedCheckpointProviderAdapter.reconcile_append_outcome(...)` performs an authenticated read of the current signed tip and classifies the candidate:

- `ALREADY_APPENDED`: the current authenticated record is exactly the proposed candidate.
- `NOT_APPENDED`: the current state still equals the expected previous record, or remains uninitialized for an attempted bootstrap.
- `CONFLICT`: the current authenticated tip is any other state. Do not retry against a newly observed tip automatically.
- Provider read failures raise `V2CheckpointProviderError`; invalid signatures or records fail closed.

The caller must supply the same expected sequence, expected record hash, and canonical candidate bytes used for the ambiguous append. The helper does not perform another write.

## Important limit

A signed latest-tip read proves only the provider's current authenticated tip. If the provider has advanced beyond the candidate, that read alone cannot establish whether the candidate was previously appended and later superseded, or never appended. The helper therefore returns `CONFLICT`, not a guessed historical answer. Resolving that case requires authenticated append-only history or an independently trusted audit log.

The tests use an in-memory signing backend and ephemeral test keys only. They validate classification and fail-closed behavior, not durability, independent administration, linearizability, or anti-rollback protection. No concrete provider, credentials, private keys, node startup integration, consensus activation, or network service is added.


## Authenticated history verification

The authenticated provider adapter exposes `read_history_authenticated()` for a backend that implements `read_history_signed()`. It requires the complete sequence from bootstrap (sequence and height zero), verifies every signed envelope against pinned provider keys, checks contiguous sequence and height progression, validates each predecessor-record hash, and confirms that the final history item still equals a fresh authenticated current-tip read. Gaps, reordering, broken links, stale snapshots, malformed responses, and provider errors fail closed.

This is a verification contract, not a storage implementation. A concrete backend must retain the complete history durably and append-only, authenticate its history response, and protect its monotonic state against rollback. The adapter's final-tip check detects a changing snapshot but cannot prove that a malicious provider did not erase an earlier history entry and present a self-consistent truncated history. Independent retention/anti-rollback evidence and an external audit remain mandatory.
