# Protocol-v2 staged pipeline

`mg_chain_pipeline_v2.py` connects the versioned v2 block and state schemas to
signed v2 PREVOTE evidence.

## Guarantees

The pipeline verifies:

- protocol version, network, chain ID, height, parent hash, and block hash;
- that the proposer belongs to the configured `N = 3f + 1` validator set;
- canonical v2 transaction IDs and uint256-string state transitions;
- distinct signed PREVOTE messages from at least `2f + 1` configured validators;
- deterministic candidate state and state root without mutating the input state.

## Deliberate limitations

A PREVOTE quorum is evidence for a candidate only. This module does **not**:

- persist a canonical chain tip;
- sign or verify a reviewed PRECOMMIT/finality certificate;
- select a safe proposal target after a round change;
- unlock a conflicting height lock;
- provide peer networking, discovery, or crash recovery.

The result always reports `committed: false`, `finalized: false`, and
`canonical_chain_changed: false`. These flags must remain false until a separate
reviewed commit/finality state machine is implemented and tested.
