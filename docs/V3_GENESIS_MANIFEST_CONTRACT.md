# V3 Genesis Manifest Contract

Status: design contract only. This document does not create or activate a V3 genesis, allocate balances, enroll live validators, or start a network.

## 1. Purpose and version isolation

The V3 genesis manifest is the single deterministic source for the initial V3 network state and validator configuration. It must be versioned independently from V1 and V2.

- Network: MG-CHAIN
- Chain ID: 7737005
- Protocol version: 3
- Native asset: MG
- Display decimals: 18
- Hash algorithm: SHA-256 with a V3-specific domain separator.
- Canonicalization: sorted-key, compact, ASCII JSON with no floating-point values.

V3 must not accept a V2 manifest hash as a V3 genesis hash. Existing V1/V2 genesis files and hashes remain unchanged.

## 2. Required manifest fields

The proposed exact top-level fields are:

- network
- chain_id
- protocol_version
- token
- total_supply
- allocations
- validators
- validator_set_epoch
- validator_set_hash
- activation_height
- canonicalization
- hash_algorithm

The token object contains exactly symbol and decimals. The manifest rejects unknown or missing fields.

The total_supply and every allocation are canonical unsigned decimal strings bounded by uint256. The sum of all allocations must equal the declared genesis supply. The manifest does not infer an allocation for an unassigned reserve or mintable remainder; any reserve must be represented explicitly in the allocation map under an approved account rule.

The activation_height is a positive integer. It is a manifest parameter, not proof that a live chain has activated.

## 3. Account identifier decision

The existing mg1-... expression is a prototype validation pattern, not a cryptographic wallet-address specification. V3 must not silently treat it as a finalized address format.

Before implementation, a separate address decision must define:
- public-key or account derivation method;
- cryptographic algorithm and key encoding;
- network/version prefix;
- checksum and canonical text encoding;
- invalid, zero, and reserved account handling;
- test vectors and cross-language validation.

Until that decision is approved, the manifest schema may describe allocations abstractly, but no V3 account string format is finalized.

## 4. Validator identity and set

The manifest contains validator identity to public-key mappings only; private keys are never included.

- Validator count must satisfy N = 3f + 1 and N >= 4.
- Every validator identity must be re-derived from its canonical public key encoding.
- Duplicate public keys and duplicate identities are rejected.
- The key algorithm, DER/SEC1 encoding, signature algorithm, and identity derivation must exactly match the V3 consensus crypto specification.
- A valid manifest does not prove that validators are online, independently operated, or controlled by distinct parties.

The initial validator set hash must be deterministic and included in the genesis commitment. The V3 commit store must persist the genesis validator-set epoch and hash, then require the externally trusted transition-journal anchor to match both the genesis epoch and the hash recomputed from the supplied public keys. A valid but unrelated transition history must not authorize a block on this genesis.

## 5. Canonical hash

The genesis hash is SHA-256 over a V3-specific domain prefix followed by canonical manifest bytes.

The domain identifier must be distinct from:
- MG-CHAIN-GENESIS-MANIFEST-v2;
- V1 genesis or block hash domains;
- V3 block, transaction, state, certificate, and transition-history domains.

The exact byte sequence, including the terminating zero byte, must be fixed in code and published in Python and JavaScript golden vectors before the manifest is accepted.

## 6. Initial state derivation

A pure V3 genesis-state function must derive:
- protocol version 3;
- the exact account allocation map;
- zero initial nonce for each allocated account;
- the declared total supply;
- deterministic initial state root.

The derived account-balance sum must equal total supply. Genesis derivation must not write a database, sign votes, activate validators, or mutate a canonical tip.

## 7. Required tests

- exact schema and rejection of unknown/missing fields;
- wrong network, chain ID, protocol version, decimals, or activation height;
- canonical uint256 parsing and rejection of leading zeros, signs, floats, and overflow;
- allocation sum below/above total supply;
- malformed, duplicate, or non-canonical validator keys and identities;
- validator cardinality N = 3f + 1;
- deterministic manifest hash and initial state root;
- V3 genesis hash/state-root domain separation from V1 and V2;
- Python/JavaScript golden vectors;
- altered allocation, validator key, or metadata changes the genesis hash;
- no private-key fields are accepted;
- reject a transition-journal trust anchor whose validator-set epoch or public-key hash differs from the committed Genesis validator set.

## 8. Decisions required before implementation

The following must be explicitly approved and must not be guessed:
1. V3 account-address derivation and canonical encoding.
2. V3 validator public-key/signature encoding and identity derivation.
3. Exact total-supply and genesis-allocation policy, including any reserve.
4. V3 genesis domain bytes and canonical field ordering.
5. Whether activation height is fixed at one or selected by a future migration/activation process.

This document is a reviewable design contract only. It does not create balances, establish consensus, or make MG Coin live or redeemable.
