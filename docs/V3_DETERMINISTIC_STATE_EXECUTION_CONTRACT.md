# V3 Deterministic State Execution Contract

Status: design gate only. This document defines the next implementation boundary; it does not execute transactions, write state, commit blocks, or establish finality.

## 1. Protocol isolation

- V3 execution must be implemented in V3-specific modules with distinct transaction, block, and state hash domains.
- V3 must not call the V2 executor as a hidden fallback, accept a V2 execution result as V3 authorization, or reinterpret V2 persisted state as V3 state.
- Any migration from an earlier state format requires an explicit, separately reviewed migration specification and a committed migration root.
- All consensus-visible encodings must be canonical and deterministic across supported implementations.

## 2. Initial transaction scope

The first V3 execution implementation is limited to a native MG Coin transfer transaction. Minting, burning, staking, validator rewards, fees, smart contracts, and arbitrary application calls are out of scope until separately specified.

A transfer must bind:
- protocol version and chain ID;
- sender and recipient account identifiers;
- positive canonical integer amount in the chain's smallest unit;
- sender nonce;
- transaction type and canonical transaction identifier.

Amounts, balances, supply, and nonces must use canonical decimal strings backed by bounded unsigned integer arithmetic. Floating-point values and JavaScript Number arithmetic are forbidden for consensus amounts. The 18-decimal display convention is a wallet/UI conversion only; consensus stores integer base units.

## 3. State invariants

The V3 state schema must include:
- protocol version 3;
- a deterministic account map;
- each account's canonical balance and nonce;
- canonical total supply.

Validation must reject:
- unknown or missing state/account fields;
- malformed account identifiers;
- non-canonical numeric strings, negative values, or values above the selected integer bound;
- a sum of balances that differs from total supply;
- duplicate or malformed account entries;
- non-deterministic encodings.

The exact account identifier format and genesis allocation must be sourced from the approved V3 address/genesis specification. They must not be guessed or silently inherited from V2.

## 4. Transfer execution rules

Execution starts from a validated immutable parent state and applies transactions in block order to a private working copy.

For each transfer:
1. Validate exact transaction schema and recompute its transaction ID.
2. Require an existing sender and the exact next sender nonce.
3. Require a positive amount and sufficient sender balance.
4. Debit sender and credit recipient using checked integer arithmetic.
5. Create a recipient account with zero balance and zero nonce only if the V3 account-creation rule permits it.
6. Preserve total supply exactly.
7. Validate the resulting state before processing the next transaction.

A self-transfer must have a single unambiguous rule and tests; it must not accidentally alter supply or bypass nonce checks. Transaction order is significant. If any transaction fails, the entire block execution fails and no partial state is returned as accepted output.

No implicit fees, rewards, minting, or burning are permitted in this first scope.

## 5. Block and state-root binding

A V3 block must explicitly bind:
- network, chain ID, protocol version 3;
- height and parent block hash;
- proposer identity;
- ordered transaction list;
- resulting state root;
- canonical block hash over the specified fields.

The execution result must return the resulting state and its recomputed V3 state root. The candidate is valid only when the block's declared state root equals the independently recomputed root. The block hash must not be used as a substitute for state-root verification.

The V3 block schema and hash field order must be specified before implementation. Existing V1/V2 block hashes must remain unchanged.

## 6. Required deterministic tests

- identical input state and block produce byte-identical state and root;
- transfer success, recipient creation, and self-transfer behavior;
- wrong sender nonce, unknown sender, zero amount, insufficient balance;
- integer overflow/underflow and malformed decimal encodings;
- duplicate transaction IDs and altered transaction payloads;
- transaction ordering and dependent sequential transfers;
- failure in a later transaction returns no accepted partial state;
- total-supply conservation after every transaction and full block;
- wrong chain, protocol version, parent, height, or declared state root;
- canonical JSON and cross-language golden vectors;
- V2/V3 domain separation and rejection of V2 envelopes by V3 validators.

## 7. Integration boundary

The execution engine is a pure deterministic function:
'execute_v3(block, parent_state, expected_parent, expected_height) -> execution_result'.

It must not:
- access a database or network;
- read local clocks or random values;
- sign votes or select validators;
- mutate the caller's parent state;
- mark a candidate committed or finalized.

A later commit-store layer may consume only a fully validated V3 execution result together with the V3 evidence gate and an atomic compare-and-swap tip check. That storage work is a separate phase.

## 8. Release gate

This contract is not an implementation or a production readiness claim. Before implementation, the V3 account/address format, genesis allocation, integer bound, and exact block/state canonical hash fields must be approved and covered by golden vectors. Until then, no V3 state execution or commit claim is permitted.
