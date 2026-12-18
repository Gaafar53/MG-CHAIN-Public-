# Experimental Block Batch Verification

Status: **sequential batch verification only; not network synchronization or canonical-chain adoption**.

`mg_chain_sync.py` validates a bounded batch of received block candidates against a
caller-supplied trusted parent height, parent hash, parent state, and validator
public-key set. Every block is checked through the existing block-envelope,
validator-signature quorum, and deterministic state-execution pipeline. Each
subsequent block must extend the exact hash of the preceding verified block.

Limits:
- 1–32 blocks per batch.
- 8 MiB maximum canonical JSON batch size.
- Each block must pass the existing block and transaction size limits.
- Validator signatures and deterministic state transitions are checked per block.
- A malformed block, height gap, wrong parent link, invalid quorum, or invalid
  state transition rejects the whole batch.

The result is an in-memory staged sequence. It does not persist received blocks,
change a canonical chain tip, choose between competing forks, establish consensus
finality, or communicate over the peer runtime. The caller must obtain the starting
state/hash and validator configuration from a trusted source. Network transport,
chunked transfer, peer synchronization policy, fork choice, canonical commit,
rollback/recovery, and independent security review remain future work.

Do not describe this component as a live public network or as proof that separate
validators are independently operated.
