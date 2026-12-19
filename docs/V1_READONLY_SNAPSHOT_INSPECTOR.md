# V1 read-only snapshot inspector

## Purpose

`mg_chain_v1_snapshot_inspector.py` checks a supplied V1 snapshot against a caller-pinned anchor and recomputes the V1 state root. It is deliberately read-only and does not convert balances, build a V2 genesis allocation, write a database, or authorize activation.

## Input contract

The snapshot contains exactly:

- `chain_id`
- `last_accepted_height`
- `last_block_hash`
- `state_root`
- `state` (the existing V1 state object)

The caller supplies an independently pinned expected anchor containing the first four fields. A snapshot copied from an untrusted source must not be treated as independently pinned merely because its own fields agree.

## Output and limitations

A successful report uses status `INSPECTED_ONLY_NOT_MIGRATION_AUTHORIZED`, confirms that the V1 state validates and its calculated root matches the supplied root, and checks equality with the caller's expected anchor.

The report explicitly leaves `migration_authorized` false. The V1 implementation describes balances as base units, but historical genesis/unit provenance is still unverified. The inspector therefore does not infer conversion factors or create any V2 allocation.

## Safety

- No filesystem or database writes.
- No mutation of the supplied snapshot.
- No V1-to-V2 conversion.
- No activation, commit, consensus, or finality behavior.
- Invalid state, mismatched root, malformed anchor, or unpinned snapshot fails closed.
