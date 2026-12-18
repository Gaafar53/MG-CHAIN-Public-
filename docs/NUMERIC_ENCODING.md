# MG-CHAIN numeric encoding proposal (protocol v2 candidate)

## Why this is needed

The current v1 prototype limits JSON integers to `2^53 - 1`. MG Coin is configured with 18 decimals, so one whole MG is `10^18` base units. That already exceeds the v1 limit. The current state engine therefore cannot represent normal whole-token amounts in base units.

Tracked blocker: [Issue #3](https://github.com/Gaafar53/MG-CHAIN-Public-/issues/3).

## Proposed representation

For balances, total supply, transfer amounts, and nonces, use an unsigned 256-bit integer domain:

`0 <= value <= 2^256 - 1`

At JSON and API boundaries, represent these values as canonical base-10 strings, not JSON numbers. This avoids JavaScript's IEEE-754 safe-integer precision limit and makes the wire representation explicit.

Canonical unsigned integer strings:
- Zero is exactly `"0"`.
- Positive values contain digits only and have no leading zero.
- No plus sign, minus sign, whitespace, decimal point, or exponent.
- Values above `2^256 - 1` are rejected.

MG Coin human amounts use a separate decimal-string parser with at most 18 fractional digits. The parser converts the human amount to integer base units. Floating-point values are never accepted.

## Implementation added in this commit

`mg_chain_numeric.py` provides strict uint256 parsing/encoding and MG amount conversion helpers. `mg_chain_state_v2.py` now provides a separate protocol-v2 candidate block envelope, transfer transaction ID, uint256-string state validation, deterministic transfer execution, and a v2 state root under separate hash domains. Tests cover whole-MG base-unit transfers, uint256 maximum balances, malformed numeric strings, nonce/balance rejection, deterministic execution, and v1/v2 state-root separation.

## Compatibility warning

This is a protocol-v2 candidate module only. It is deliberately not connected to the existing v1 transaction IDs, block hashes, state roots, or state engine. Existing v1 hashes must not be silently reinterpreted. A later migration must:
1. Freeze a versioned transaction and state schema.
2. Define canonical JSON bytes for numeric strings.
3. Publish golden transaction-ID, block-hash, and state-root vectors.
4. Verify the published [v2 golden hash vectors](V2_GOLDEN_VECTORS.md) in at least two independent language implementations. Python and JavaScript now reproduce the published transaction ID, block hash, and state root in separate CI jobs.
5. Define genesis migration and replay behavior before any live network uses the new format.

## Current status

The existing v1 state engine remains limited to safe integers and is not suitable for representing the configured 18-decimal MG asset in base units. The v2 module is an isolated candidate implementation and is not wired into the v1 pipeline, candidate store, validator vote format, genesis, or peer synchronization. Python and JavaScript CI jobs now reproduce the published golden transaction ID, block hash, and state root. No migration, canonical commit, or finality exists. These additions are not evidence of a transferable token, public testnet, or mainnet.
