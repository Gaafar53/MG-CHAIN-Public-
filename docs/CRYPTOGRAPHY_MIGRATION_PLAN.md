# MG-CHAIN Cryptography Backend Migration Plan

**Status:** Required before production use; not yet implemented.  
**Current dependency:** `ecdsa==0.19.2` (pinned to include its DER parsing fix).  
**Known residual issue:** PYSEC-2026-1325 / CVE-2024-23342 remains applicable.

## Why this migration is required

The current pure-Python ECDSA implementation is used for P-256 key creation,
signing, peer authentication, validator votes, and identity derivation.
The upstream advisory describes a timing side-channel affecting key generation
and signing. Version 0.19.2 fixes a separate DER parsing issue; it does not fix
the timing advisory. Dependency audit must therefore continue to report this
finding until the implementation is replaced.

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
