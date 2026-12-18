# Protocol V2 Genesis Manifest Candidate

Status: **candidate format only; not an activated chain genesis**.

The manifest is a deterministic commitment to the MG-CHAIN V2 network identity,
token parameters, initial allocations, validator public keys, activation height,
and canonicalization/hash identifiers.

## Required fields

- `network`: `MG-CHAIN`
- `chain_id`: `7737005`
- `protocol_version`: `2`
- `token`: symbol `MG`, decimals `18`
- `total_supply`: canonical uint256 decimal string
- `allocations`: account-to-canonical-uint256 map; sum must equal supply
- `validators`: `mgp1-` identity to canonical P-256 DER public key hex
- `activation_height`: positive integer
- `canonicalization`: `json-sort-keys-compact-ascii-v1`
- `hash_algorithm`: `sha256-domain-separated-v1`

The validator set must contain N = 3f + 1 keys, at least four. Every identity is
re-derived from its DER public key and compared before the manifest is accepted.
No private keys are included or required.

## Hash

The manifest hash is SHA-256 over the domain prefix
`MG-CHAIN-GENESIS-MANIFEST-v2\0` followed by canonical JSON (sorted keys,
compact separators, ASCII encoding). Amounts are decimal strings; floats are
not part of this schema.

## Safety boundary

`mg_chain_genesis_v2.py` only validates and hashes candidate manifests and can
derive a detached initial V2 state. It does not write the canonical store,
activate protocol V2, sign for validators, start nodes, or establish finality.
A real deployment still requires independently operated validator keys,
published manifest/hash agreement, V2 vote/certificate rules, durable
anti-equivocation, versioned persistence and sync, and external security review.
