# MG-CHAIN validation pipeline

`mg_chain_pipeline.py` composes three existing experimental components:

1. Canonical block-envelope and parent/height validation.
2. Signature and quorum verification against an explicitly supplied validator public-key map.
3. Ordered transfer execution against an in-memory state copy.

The block proposer must be present in that configured validator map. The certificate must match the exact block height, round, block hash, and parent hash. State execution is returned as a candidate state and deterministic state root.

## Important boundaries

This is a validation-and-staging pipeline, not a consensus implementation. A successful result means only that this code accepted the envelope, supplied signatures, and supported state transitions under the supplied configuration.

It does **not**:
- prove that validator operators are independent or that the validator set is trustworthy;
- establish leader election, network-wide agreement, fork choice, or consensus finality;
- persist state or protect against rollback/restarts;
- commit a block or change a canonical chain;
- implement signed user transactions, mempool policy, fees, minting, or burning.

The result deliberately reports `staged: true`, `committed: false`, `finalized: false`, and `persisted: false`. Do not expose this prototype as a production network.
