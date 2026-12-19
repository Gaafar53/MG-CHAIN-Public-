# V3 Genesis Validator Identity Decision

Status: compatibility decision proposal, documentation only.

## Decision

The V3 genesis manifest's validator entries use the validator identity and public-key representation already implemented by the V3 vote verifier:

- Curve: NIST P-256 / secp256r1.
- Public-key encoding: canonical DER SubjectPublicKeyInfo (SPKI).
- Validator identity: `mgp1-` followed by the lowercase hexadecimal SHA-256 digest of the canonical SPKI DER bytes.
- Signature representation used by the existing V3 vote envelope: ASN.1 DER ECDSA with SHA-256.
- The genesis manifest stores public-key bytes only, encoded as lowercase hexadecimal DER. Private keys are prohibited.

This decision aligns genesis validator entries with `validator_id_v3`, `validator_set_hash_v3`, and the V3 vote verification path in `mg_chain_consensus_votes_v3.py`, and with the P-256 DER compatibility boundary in `mg_chain_crypto.py`.

## Validation requirements

A V3 manifest validator entry must be rejected unless:

1. The DER bytes parse as a P-256 public key.
2. Re-serialization as canonical SPKI DER is byte-identical to the supplied bytes.
3. The supplied identity exactly equals `mgp1-` plus lowercase SHA-256 hex of those DER bytes.
4. No public key or identity is duplicated.
5. The validator set cardinality satisfies `N = 3f + 1` and `N >= 4`.

The manifest hash must commit to the sorted validator entries, including both identity and canonical public-key bytes. The V3 genesis hash domain remains distinct from every V1, V2, and other V3 hash domain.

## Scope and limitations

- This does not define or approve V3 account/wallet address derivation.
- It does not select genesis supply, allocations, reserve policy, or activation height.
- It does not enroll live validators or prove independent operation.
- It does not authorize signing, block commits, public networking, or finality.
- It is not an independent cryptographic audit.

## Required tests before implementation

- Fixed SPKI DER fixtures for valid P-256 keys.
- Reject wrong-curve, malformed, non-canonical, and oversized DER.
- Verify exact validator identity derivation and reject mismatches.
- Reject duplicate keys and duplicate identities.
- Verify deterministic sorted validator-set and genesis commitments.
- Python/JavaScript golden vectors for identity and manifest bytes.
