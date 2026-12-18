# MG-CHAIN Cryptography Backend Migration Plan

**Status:** Required before production use; not yet implemented.  
**Current dependency:** `ecdsa==0.19.2` (pinned to include its DER parsing fix).  
**Known residual issue:** PYSEC-2026-1325 / GHSA-wj6h-64fc-37mp / CVE-2024-23342 remains applicable.

## Why this migration is required

The current pure-Python ECDSA implementation is used for P-256 key creation,
signing, peer authentication, validator votes, and identity derivation. The
GitHub-reviewed advisory GHSA-wj6h-64fc-37mp (CVE-2024-23342; mirrored as
PYSEC-2026-1325) describes a Minerva timing side-channel affecting P-256 key
generation, ECDSA signing, and ECDH; signature verification is not affected.
The advisory states that upstream considers side-channel attacks out of scope
and does not plan a fix. The repository's CI audit of ecdsa 0.19.2 reports this
finding. Version 0.19.2 fixes a separate DER parsing issue only. Using
sign_deterministic instead of sign_digest is not accepted as remediation: it
does not replace the pure-Python secret-key arithmetic or establish constant-
time behavior.

## Migration requirements

1. Select a maintained cryptographic backend that uses a reviewed native
   implementation for P-256 operations and documents its side-channel
   protections. Do not write custom elliptic-curve arithmetic.
2. Define one versioned public-key encoding and one signature encoding.
   Existing peer IDs are hashes of DER public-key bytes, so changing DER
   representation requires a coordinated protocol-version migration.
3. Implement a narrow internal crypto interface for:
   - P-256 key generation and secure private-key loading;
   - public-key serialization and parsing;
   - deterministic or backend-managed ECDSA signing;
   - signature verification;
   - strict malformed-key and malformed-signature rejection.
4. Migrate every production import and call site in peer identity, handshake,
   TLS identity binding, block certificates, validator votes, round changes,
   and V2 vote verification.
5. Migrate test fixtures to the same interface. Keep cross-language golden
   vectors and add compatibility tests for valid signatures, invalid
   signatures, malformed DER, wrong curves, and identity mismatch.
6. Do not silently reinterpret existing peer IDs or validator keys. Publish a
   versioned migration procedure and require explicit operator re-enrollment
   if the public-key encoding changes.
7. Run the full Python and Node test suites, dependency audit, static scan,
   fuzz tests for key/signature parsers, and an independent cryptographic review.

## Release gate

Until all migration steps are complete and reviewed:
- do not use this prototype for production private keys or valuable funds;
- do not enable public validator signing or public network ingress;
- do not treat a clean signature-verification suite as proof that signing is
  side-channel safe;
- do not suppress or ignore the dependency-audit finding.

The pin to 0.19.2 is only a narrow maintenance improvement for the separate
DER parsing issue. It is not a remediation for the timing side-channel.


## Current repository audit evidence

GitHub Actions run 50410903332 executed `pip-audit -r requirements.txt` against
`ecdsa==0.19.2` and failed with two duplicate records for
`PYSEC-2026-1325`. The duplicate rows represent the same advisory, not two
different vulnerabilities. The static Bandit scan in that run passed.
The full Python and Node workflow run 50410923452 passed after the dependency
pin, but passing functional tests does not remediate this security advisory.

Authoritative advisory references:
- GHSA-wj6h-64fc-37mp (GitHub-reviewed advisory).
- CVE-2024-23342 (NVD identifier).
- PYSEC-2026-1325 (Python advisory database identifier).

Migration acceptance criteria:
- No production imports from the `ecdsa` package remain.
- All signing and key-generation operations use a reviewed native backend.
- Public-key DER bytes and peer-ID derivation are proven byte-compatible with
  golden fixtures, or a versioned identity migration is specified.
- Cross-version signature verification tests cover existing stored evidence.
- Dependency audit passes without suppressing or ignoring this advisory.
- Independent cryptographic review approves the migration.


## Implementation progress — native backend migration started

The first implementation slice is now in the repository:

- Added `mg_chain_crypto.py`, using the `cryptography` package's OpenSSL-backed
  P-256 key operations and ASN.1 DER encodings.
- Migrated node identity key generation, PEM loading/storage, and public-key
  serialization to the native backend while retaining the existing
  SubjectPublicKeyInfo DER form used for `mgp1-` identity derivation.
- Migrated the certificate, peer handshake, phase-vote, v2-vote, and round-change
  signing/verification modules to the new compatibility surface.
- Migrated test key fixtures away from direct `ecdsa` imports.
- Removed `ecdsa` from runtime requirements.
- CI then reported new advisories in the initially selected `cryptography 46.0.7`.
  The requirement has been raised to `cryptography>=50.0.0,<52.0.0`.
  GitHub Actions dependency audit and Bandit both passed in run 50411847685.
- The full Python suite passed: 187 tests, run 50411847663. Node v2 golden
  vectors also passed in that run.

This is a staged migration, not a claim of final cryptographic approval.
Remaining acceptance work includes explicit compatibility fixtures for legacy
PEM and public DER, review of every signature call site, cross-version
verification of stored signatures, and independent cryptographic review. OpenSSL-backed ECDSA signatures are
DER-encoded but randomized; consumers must verify signatures, not compare
signature byte strings for equality.
