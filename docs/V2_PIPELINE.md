# Protocol-v2 staged pipeline

mg_chain_pipeline_v2.py connects the versioned V2 block and state schemas to signed V2 PREVOTE evidence. It returns an in-memory candidate only.

## Guarantees

The staging pipeline verifies:

- protocol version, network, chain ID, height, parent hash, and block hash;
- that the proposer belongs to the configured N = 3f + 1 validator set;
- canonical V2 transaction IDs and uint256-string state transitions;
- distinct signed PREVOTE messages from at least 2f + 1 configured validators;
- deterministic candidate state and state root without mutating the input state.

## Staging-pipeline limitations

This module itself does not:

- persist a canonical chain tip;
- verify PRECOMMIT evidence;
- select a safe proposal target after a round change;
- persist or recover a chain;
- provide peer networking or discovery.

Its result always reports committed: false, finalized: false, and
canonical_chain_changed: false.

## Separate local commit and recovery components

mg_chain_commit_store_v2.py is a separate component. It revalidates a V2
candidate, verifies a matching PRECOMMIT quorum, requires verified signed
round-change evidence for non-zero rounds, and atomically advances its own
SQLite V2 tip. Its commit result still reports finalized: false.

mg_chain_trusted_recovery_v2.py provides a read-only verifier requiring an
operator-pinned genesis manifest/hash and trusted validator keys. It verifies
stored phase certificates and replays the chain state from genesis. The current
verifier supports only the validator set in the genesis manifest; validator-set
epoch transitions are not yet supported.

These components are not wired into V1 canonical storage, node startup, or the
current V1 peer-sync path. They are local experimental components, not an
activated network consensus or production finality implementation.
