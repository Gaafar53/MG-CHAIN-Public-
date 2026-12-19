# V2 Commit-Store Recovery — Trust Boundary

**Status: local integrity checks implemented; trusted recovery is not complete.**

The SQLite commit store currently checks local database consistency:
- stored block envelopes and their hashes;
- sequential heights and parent links between stored rows;
- deterministic state validation and state-root equality;
- equality between the last stored block and the local tip row.

These checks detect accidental corruption and several classes of inconsistent database edits. They do not establish that the database was originally populated from an authorized genesis configuration or from a trusted validator quorum.

## Explicit trust inputs still required

A future trusted-recovery API must require, rather than infer:

1. A genesis manifest and a genesis-manifest hash pinned out-of-band by the network operator. The manifest hash must be recomputed with `genesis_manifest_hash`; the first committed block's parent reference and initial state must be checked against this pinned configuration.
2. A validator-set configuration with an explicit epoch and canonical digest, supplied from a trusted configuration source. A key map stored only inside the same database is not a trust anchor.
3. Re-verification of each stored PREVOTE and PRECOMMIT certificate against that trusted validator set, including exact network, chain, protocol, height, round, phase, block hash, parent hash, distinct signer membership, and quorum.
4. Deterministic replay of each block from the trusted genesis state, comparing every resulting state and state root with the stored record.
5. A reviewed rule for validator-set transitions and historical epochs before any block signed under a changed set can be accepted.

## Why the current API is not enough

`verify_recovery()` has no trusted genesis manifest or validator-key argument. It therefore cannot authenticate the first block's parent against an operator-pinned genesis or re-check the stored vote signatures. `get_tip()` calls this local consistency check, not full cryptographic recovery.

Do not describe the result as trusted chain recovery, public consensus, or finality. Do not add a default genesis hash, generate a trust anchor from the database being checked, or silently trust the validator keys stored alongside the certificates.

## Safe next implementation boundary

Add a separately versioned recovery API whose required arguments include the pinned genesis hash/manifest and trusted validator-set history. It should fail closed when any required trust input is absent. Before connecting it to startup or canonical tip access, specify the configuration format and add tests for:
- wrong or changed pinned genesis;
- first-block parent/state not matching genesis;
- unknown or changed validator-set epoch/digest;
- invalid, duplicate, missing, or insufficient historical signatures;
- replayed or altered block/state records;
- validator-set transition boundaries;
- restart with a valid database and with each corrupted fixture.

Until that API is implemented and independently reviewed, the existing store remains a local durable commit prototype, not a production recovery mechanism.
