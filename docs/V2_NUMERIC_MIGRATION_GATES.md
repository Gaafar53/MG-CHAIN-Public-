# MG-CHAIN protocol-v2 numeric migration gates

## Status

Planning document only. Protocol v2 remains an isolated deterministic execution candidate. This document does not activate v2, change canonical chain state, authorize a network launch, or declare v1 balances convertible.

## Why a direct in-place change is unsafe

Protocol v1 encodes balances, supply, transfer amounts, and nonces as JSON integers bounded by JavaScript's safe-integer limit. Protocol v2 uses canonical unsigned uint256 decimal strings and separate transaction, block, and state hash domains. Changing the v1 representation in place would change transaction IDs and state roots and could make existing records unverifiable.

The current `mg_chain_state.py` source explicitly describes balances as integer base units, and its transfer validation error also calls the amount a base-unit value. This is the strongest unit evidence in the current implementation; the V2 migration must preserve those integers as base units rather than multiply them by 10^18. However, the V1 safe-integer ceiling is only 9,007,199,254,740,991 base units, or 0.009007199254740991 MG. Consequently V1 cannot represent one whole MG (10^18 base units), and it cannot represent a 1,000,000 MG supply in that unit. Before conversion, a real historical snapshot and the genesis/supply source must be checked against this implementation-level contract. If they disagree, migration must stop and the discrepancy must be resolved explicitly; do not silently reinterpret the old values.

## Required migration inputs

Before implementation can be considered, the project must publish and independently verify:

1. A frozen v1 snapshot identified by chain ID, last accepted height, block hash, and v1 state root.
2. An explicit statement of the unit represented by every v1 balance and supply value. If that meaning cannot be proven from the historical protocol, migration must stop rather than guess.
3. A deterministic conversion policy for every account, nonce, total supply, and any reserved or unallocated supply. The policy must define rounding (preferably no rounding; reject unrepresentable values).
4. A v2 genesis manifest containing the exact converted allocations, validator public keys, activation height, and manifest hash.
5. Golden vectors for the snapshot-to-v2-genesis conversion, transaction IDs, block hashes, and state roots, reproduced by independent Python and JavaScript implementations.
6. A validator transition/activation policy specifying which protocol version and validator-set epoch may authorize the activation boundary.

## Required safety invariants

- Never rewrite or reinterpret v1 transaction IDs, block hashes, state roots, or stored records.
- Never accept a v1 and v2 block as interchangeable at the same height.
- The v2 state total must equal the v2 genesis total exactly; account balances plus any explicitly modeled reserve must conserve supply.
- Every converted value must be a canonical uint256 decimal string and pass range checks before hashing or execution.
- Conversion must be deterministic, repeatable, and idempotent for the same pinned snapshot and manifest.
- Any missing account, ambiguous unit, overflow, duplicate allocation, supply mismatch, or hash mismatch must fail closed.
- A restart must recover the same version, activation height, snapshot anchor, and v2 state root; it must not infer activation from a local configuration toggle.
- Peer compatibility and validator vote/certificate formats must explicitly bind protocol version and activation context before nodes can exchange or accept v2 state.
- A local execution result is not a commit, finality proof, or evidence that a peer network is active.

## Implementation sequence

### Gate A — Freeze and prove the conversion contract

Produce a machine-readable migration fixture from a known v1 snapshot. Include at least zero, one base unit, one whole MG (10^18 base units), fractional MG, the largest permitted v2 value, overflow, and a deliberately ambiguous legacy-unit case. Verify the fixture in Python and JavaScript.

**Exit condition:** every field's historical unit is proven, and both implementations produce byte-identical canonical manifest bytes and the same manifest hash.

### Gate B — Build a read-only migration verifier

Add a tool that reads a pinned v1 snapshot and candidate v2 manifest, validates all invariants, and emits a report only. It must not write canonical storage, modify the v1 database, or activate a node.

**Exit condition:** positive, negative, tampering, replay, and idempotency tests pass; repeated runs produce the same report digest.

### Gate C — Add versioned storage and recovery

Only after Gate B, design separate v2 storage namespaces and recovery anchors. Preserve v1 data as read-only history. Recovery must verify the pinned v1 snapshot, migration manifest, v2 genesis hash, and subsequent v2 state roots.

**Exit condition:** crash/restart and corruption tests demonstrate deterministic recovery without cross-version state mixing.

### Gate D — Integrate protocol-version negotiation and execution

Only after Gate C, bind protocol version and activation height into block validation, peer handshakes, validator vote/certificate verification, and local node execution. Reject downgrade, mixed-version, and wrong-epoch messages.

**Exit condition:** integration tests cover activation boundary, restart, replay, peer mismatch, and validator-set changes. No consensus/finality claim is permitted unless a separate end-to-end consensus implementation and tests establish it.

## Current repository boundary

- `mg_chain_numeric.py` defines uint256 and 18-decimal conversion helpers.
- `mg_chain_state_v2.py` validates and deterministically executes candidate v2 transfer state under separate hash domains.
- `mg_chain_genesis_v2.py` builds and validates a candidate v2 genesis manifest.
- `docs/NUMERIC_ENCODING.md` and `docs/V2_GOLDEN_VECTORS.md` describe the candidate encoding and cross-language fixtures.
- `mg_chain_block.py` and `mg_chain_state.py` remain v1 and retain the safe-integer limit.
- The v2 candidate is not connected to canonical node startup, v1 persistence, validator consensus, or peer synchronization.

## Explicit non-goals

This work does not change MG Coin's 18 decimals or supply, mint or distribute tokens, create transferable value, enable a public testnet/mainnet, expose a node to the internet, or assert that consensus finality is operational.
