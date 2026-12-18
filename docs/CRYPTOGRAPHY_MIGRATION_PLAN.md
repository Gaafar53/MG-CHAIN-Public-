# MG-CHAIN Cryptography Backend Migration Plan

**Status:** Native backend migration implemented in stages; independent cryptographic review and legacy cross-version fixtures remain release gates.  
**Current dependency:** `cryptography>=50.0.0,<52.0.0`.  
**Previous dependency:** Pure-Python `ecdsa==0.19.2`, affected by PYSEC-2026-1325 / GHSA-wj6h-64fc-37mp / CVE-2024-23342.

## Security motivation

The previous pure-Python ECDSA implementation used P-256 operations for key
creation, signing, peer authentication, validator votes, and identity
derivation. The Minerva timing side-channel advisory affects secret-key
operations in that implementation. Pinning `ecdsa==0.19.2` fixed a separate
DER parsing issue only; it did not remediate the timing finding.

MG-CHAIN now delegates P-256 key generation, loading, serialization, signing,
and verification to the native OpenSSL-backed `cryptography` package. This
reduces reliance on Python-level secret-key arithmetic. It is not a claim that
the whole application or its operational environment has been independently
audited or certified.

## Implemented migration work

- Added `mg_chain_crypto.py` as the compatibility boundary for P-256 key
  generation, unencrypted PEM loading/storage, private DER handling,
  SubjectPublicKeyInfo public DER, and ASN.1 DER ECDSA signatures.
- Migrated node identity handling and the production certificate, peer
  handshake, consensus vote, V2 vote, and round-change modules.
- Migrated test fixtures and call sites away from direct `ecdsa` imports.
- Removed `ecdsa` from runtime requirements and selected
  `cryptography>=50.0.0,<52.0.0` after CI identified advisories in the
  initially selected older cryptography release.
- ECDSA signatures are backend-generated and randomized. Consumers must
  verify signatures; they must not rely on byte-for-byte signature equality.
- Encrypted PEM private-key loading is not currently supported by the
  compatibility API; existing node identity storage uses unencrypted PEM
  protected by filesystem permissions.

## CI evidence

Latest recorded checks for the crypto compatibility changes:

- Python workflow run `50413135236`: 195 Python tests passed; Node V2 golden
  vector job passed.
- Security workflow run `50413135455`: dependency audit passed and Bandit
  static scan passed.
- Focused crypto tests now include fixed SEC1 PEM / SPKI DER fixtures,
  unchanged public-key hash derivation, a fixed ASN.1 DER signature
  verification fixture, and malformed-signature rejection.
- The fixed fixtures validate the historical wire encodings; they are not
  captured production wallet backups or an archive of historic on-chain
  signatures.
- These are automated CI results, not an independent security audit and not
  evidence of successful deployment on Android/Termux.

## Remaining release gates

1. Add fixed legacy-format fixtures produced by the previous implementation
   and prove that old unencrypted SEC1 PEM private keys and existing
   SubjectPublicKeyInfo DER public keys load with byte-identical public DER
   and unchanged peer-ID derivation.
2. Verify stored legacy signatures across the migration boundary using
   independently captured pre-migration signature fixtures.
3. Review every production signing and verification call site, including
   exception handling for malformed DER and protocol-level signature
   canonicalization assumptions.
4. Add parser fuzzing and malformed-signature tests; the current focused
   backend tests cover P-256 round trips, DER signatures, message binding,
   wrong-curve rejection, and malformed key DER, but are not a substitute for
   fuzzing.
5. Obtain an independent cryptographic review of the backend integration,
   identity compatibility, signature handling, and threat model.
6. Confirm supported `cryptography` wheels/build behavior on the actual
   deployment platform before claiming Termux compatibility.

Until these gates are met:
- do not use this prototype to protect valuable funds or production private
  keys;
- do not enable public validator signing or public network ingress;
- do not treat passing CI as proof of side-channel resistance or production
  readiness;
- do not claim an independent audit or certification.

## Historical advisory evidence

The previous dependency audit identified
`PYSEC-2026-1325` / `GHSA-wj6h-64fc-37mp` / `CVE-2024-23342` for the
pure-Python ECDSA dependency. The earlier pin to `ecdsa==0.19.2` addressed a
separate DER parsing issue only. The current runtime requirements no longer
include that package, and the latest dependency audit passed without
suppressing the finding.
