# V2 Commit-Store Recovery — Trust Boundary

**Status: local commit storage and read-only trusted-recovery verification are implemented; operational integration and validator-set transitions remain incomplete.**

## Recovery levels

The V2 components expose two distinct verification levels.

### Local structural recovery

V2CommitStore.verify_recovery() checks:
- stored V2 block envelopes and their hashes;
- sequential heights and parent links between stored rows;
- deterministic state validation and state-root equality;
- equality of the last stored block and the local tip row.

get_tip() invokes this structural check. It does not authenticate the database against an authorized genesis configuration or verify the stored vote signatures. Treat it as local database consistency checking only.

### Trusted cryptographic recovery

verify_trusted_recovery_v2 is a read-only verifier that requires:
1. a valid genesis manifest and its expected hash pinned outside the SQLite database;
2. a trusted validator public-key map that exactly matches the validator keys committed in that manifest;
3. when rollback resistance is required, an independently persisted expected tip checkpoint (height and block hash), supplied through the optional expected_tip argument.

It then checks the local store structure, verifies each stored PREVOTE and PRECOMMIT quorum against those trusted keys, re-verifies persisted signed round-change evidence for non-zero rounds, re-executes every block from the manifest-derived genesis state, and compares every recovered state and state root with the stored records.

When expected_tip is supplied, recovery requires that checkpoint to be an ancestor of the local tip: it rejects a database behind the checkpoint and verifies the exact block hash at the checkpoint height while replaying every block and certificate from trusted genesis. This permits a locally committed suffix to be cryptographically checked after a crash before external checkpoint advancement; the result labels that suffix as uncheckpointed. It does not itself authorize or perform advancement. Without an independently stored checkpoint, an older internally consistent database snapshot is indistinguishable from a legitimately shorter chain. The checkpoint must therefore be stored and advanced outside the SQLite database; keeping it beside the database in the same rollback domain does not provide rollback resistance.

This verifier does not modify the store, activate V2, connect to node startup, or establish production finality. It currently supports only the single validator set committed in the genesis manifest. Validator-set epoch transitions and historical validator-key schedules are not supported.

## Remaining trust and integration gaps

- The pinned genesis manifest/hash and trusted validator keys must be supplied by an operator-controlled source independent of the database. The code cannot establish that an operator's chosen trust anchor is socially or organizationally authoritative.
- The trusted recovery API is not yet a mandatory startup gate; callers can still use the lower-level local get_tip() structural check.
- Validator-set transitions require an authenticated epoch history, canonical set digests, transition evidence, and historical signature verification. The current trusted verifier rejects a trusted-key map that differs from the genesis set.
- The V2 commit store is separate from V1 storage and is not connected to V1 block processing, peer synchronization, or an activated protocol-version schedule.
- Local SQLite commit and cryptographic recovery are not evidence that validators are independently operated or that a distributed network is live.
- V2 commit results continue to report finalized: false; do not describe them as production finality.

## Required work before operational integration

Before making trusted recovery a startup gate or connecting the V2 tip to any node runtime:

- define an operator configuration format and secure distribution/pinning procedure for genesis and validator history;
- make the trusted verifier the only supported route to a trusted V2 tip, with fail-closed behavior if trust inputs are absent;
- specify validator-set epoch transitions and historical key retention/verification;
- add restart and multi-height recovery tests, including a tampered first parent, altered state, wrong genesis, invalid/duplicate/missing signatures, and epoch-boundary fixtures;
- persist and advance the expected tip checkpoint in an independent rollback-resistant trust domain, and define safe checkpoint recovery/rotation;
- obtain independent protocol/security review before any public-network activation.

Until these requirements are satisfied, the V2 store remains an isolated local commit/recovery prototype, not a production chain or public consensus network.
