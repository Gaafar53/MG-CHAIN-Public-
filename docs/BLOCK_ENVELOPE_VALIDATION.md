# Experimental canonical block-envelope validator

## Purpose

`mg_chain_block.py` defines a narrow, deterministic envelope format for an MG-CHAIN block proposal. It checks:

- Network name and chain ID (`MG-CHAIN`, `7737005`).
- Expected block height and parent hash supplied by the caller.
- Proposer peer-ID string format.
- Transaction structure, deterministic transaction IDs, and duplicate transaction IDs.
- Canonical JSON encoding, bounded payload nesting, safe integer range, block size, and transaction count.
- The block hash computed from the canonical envelope fields using a domain-separated SHA-256 digest.

## Important boundary

A successful result means only that this proposed envelope is structurally consistent with the expected height and parent hash. It does **not** prove that:

- The proposer is authorized or has signed the block.
- The transactions are valid under MG Coin or any application state rules.
- Account balances, nonces, fees, or supply are correct.
- The block is agreed by validators, committed, canonical, or finalized.
- The block is propagated to or accepted by a live public network.

No state transition is executed and no chain database is modified. The result deliberately reports `committed: false`, `finalized: false`, and `state_transition_executed: false`.

## Experimental transaction envelope

Each transaction contains exactly:

- `tx_id`: SHA-256 identifier derived from the transaction type and canonical JSON payload.
- `type`: a short lowercase transaction type label.
- `payload`: a JSON object.

Floating-point values are rejected to avoid ambiguous cross-language numeric encoding. This is a prototype envelope, not a finalized transaction protocol or compatibility guarantee.

## Run tests

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

## Status

Experimental validation component only. It is not a complete block execution engine, consensus implementation, or production blockchain component.
