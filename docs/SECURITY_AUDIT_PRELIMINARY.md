# MG-CHAIN Preliminary Security Review

**Review date:** 2026-12-19  
**Review type:** Repository-level static review and CI evidence review  
**Status:** Preliminary; not an independent third-party audit  
**Deployment decision:** NO-GO for public testnet or mainnet

## Scope reviewed

The review inspected the repository security policy and the current implementations of:
- TLS 1.3 peer transport and certificate fingerprint pinning;
- signed peer handshake and peer runtime identity binding;
- bounded block-batch retrieval and local batch validation;
- validator-set configuration, PREVOTE/PRECOMMIT gates, durable locks,
  round-change certificates, and candidate storage;
- the GitHub Actions test workflow.

## Positive controls observed

9. Peer frame parsing now rejects duplicate JSON object keys and non-finite JSON
   numeric constants, avoiding ambiguous or non-standard protocol messages.
10. Both TLS adapter and base peer runtime reject invalid host types and
    non-loopback bind targets.
11. CI Python and Node test jobs passed after the peer-frame and bind-host
    hardening changes (run 50410804974).

1. TLS peer adapter accepts literal loopback IP addresses only.
2. Server and client require explicit certificate fingerprint allowlists.
3. TLS certificate identity is compared with the signed MG peer identity.
4. Peer protocol pins public keys out-of-band and uses nonce-based signed
   handshakes with replay protection.
5. Sync requests cap batches at 32 blocks; batch validation caps encoded input
   at 8 MiB and stages results without fork choice or canonical-tip mutation.
6. Candidate storage explicitly avoids commit/finality and revalidates recovered
   state against caller-supplied trusted inputs.
7. PRECOMMIT requires matching PREVOTE quorum evidence and a durable lock.
   The current conservative implementation intentionally has no general unlock.
8. Security policy accurately warns against public deployment and real funds.

## Findings and required work

### P0 — Dependency audit confirms unresolved ECDSA timing advisory

The repository's own GitHub Actions dependency audit (run 50410903332)
reports `PYSEC-2026-1325` for `ecdsa==0.19.2`. This is the Minerva
timing-side-channel advisory (GHSA-wj6h-64fc-37mp / CVE-2024-23342).
The upstream advisory states that key generation, ECDSA signing, and ECDH
operations are affected; verification is not affected; no upstream fix is
planned. Version 0.19.2 fixes a separate DER parsing bug and does not remediate
the timing advisory. The current code uses P-256 signing and key generation,
so the dependency must not be treated as suitable for production private keys.

**Required:** migrate all secret-key operations to a reviewed native
cryptographic backend, preserve or explicitly version public-key identity
encoding, verify compatibility using golden fixtures, and require a clean
dependency audit without suppressing this finding.

### P0 — ECDSA implementation has an unresolved timing side-channel advisory

The dependency audit identified `PYSEC-2026-1325` / `CVE-2024-23342`
for the pure-Python `ecdsa` package used by peer identity, handshake, and
validator-signing code. The advisory describes a Minerva-style timing side
channel affecting P-256 key generation and signing operations; signature
verification is not affected. The upstream project states that side-channel
attacks are outside its scope and that no fix is planned. Version 0.19.2 does
not resolve this advisory; its separate DER parsing fix addresses a different
issue.

**Impact:** the current implementation must not be used for production private
keys or public validator signing. A passing signature-verification test does
not mitigate a timing leak in signing/key-generation operations.

**Required:** migrate production cryptographic operations to a maintained,
constant-time cryptographic backend with a supported P-256 implementation;
define and test canonical public-key and signature encodings; migrate every
signing, verification, key import/export, peer identity, certificate, and
consensus path; update all test fixtures; then rerun the complete suite and
dependency audit. Until this migration and independent review are complete,
keep public validator operation disabled and do not use valuable private keys
with the current prototype.

### P0 — No production consensus commit/finality protocol

The reviewed consensus modules explicitly describe themselves as experimental
foundations. The round manager advances a local round counter only; the
round-change certificate does not unlock a validator. The vote coordinator can
verify PRECOMMIT quorum evidence but deliberately does not commit or finalize.
There is no complete, independently reviewed safety/liveness proof or
production canonical-chain commit path.

**Required:** keep public deployment disabled. Complete a protocol specification,
formal safety/liveness analysis, adversarial multi-process tests, crash/restart
tests, and independent review before implementing or enabling commit/finality.

### P0 — No independent validator operation evidence

A configured validator set and cryptographic quorum do not prove that
validators are operated by independent people, hosts, networks, or
administrative domains.

**Required:** before any public testnet, document operator identity and
independence checks, separate infrastructure, key custody, monitoring,
incident response, and validator onboarding/offboarding procedures.

### P1 — Certificate lifecycle is not production-ready

The inspected TLS adapter relies on externally provisioned certificate
materials and static fingerprint allowlists. The inspected code does not
provide a complete production lifecycle for issuance, renewal, rotation,
revocation, emergency replacement, or secure distribution of trust changes.

**Required:** design and independently review certificate lifecycle and
trust-anchor governance. Do not weaken pinning or accept arbitrary certificates
to simplify deployment.

### P1 — Resource-exhaustion and operational hardening remain incomplete

The adapter sets stream limits, backlog and handshake timeouts, and sync batch
limits. The reviewed scope does not establish production-grade global/per-peer
rate limiting, connection quotas, CPU/memory budgets, queue backpressure,
abuse monitoring, or tested overload recovery across the complete runtime.

**Required:** add explicit limits and adversarial tests at every protocol layer;
measure behavior under load on isolated test infrastructure before exposure.

### P1 — Peer trust and key governance are operationally manual

The peer handshake requires out-of-band pinned peer keys. The review did not
find a complete authenticated peer discovery, trust update, key revocation, or
operator recovery workflow.

**Required:** specify and test secure peer enrollment, removal, rotation,
revocation, and recovery without accepting untrusted peer-provided trust data.

### P1 — Sync validation is not fork choice or finality

The sync verifier stages contiguous blocks against a caller-supplied trusted
parent state and validator configuration. It explicitly does not select forks,
persist a canonical tip, commit, or finalize.

**Required:** keep candidate data separate from canonical state until a reviewed
consensus commit protocol and deterministic fork-choice/recovery rules exist.

### P2 — Test evidence is not a substitute for independent audit

Passing repository CI proves only that the checked-in automated tests pass in
the configured CI environment. It does not establish production security,
independent validator operation, cryptographic implementation correctness,
or resistance to unknown attacks.

**Required:** obtain a qualified external review with a written scope, findings,
severity ratings, remediation verification, and a public summary that does not
disclose exploitable details.

## Safe verification plan

1. Keep all listeners loopback-only.
2. Run unit, integration, property-based, fuzz, and dependency checks in CI.
3. Add malformed-frame, slow-peer, oversized-message, duplicate-vote,
   equivocation, stale-certificate, restart, disk-full, and concurrent-write
   tests.
4. Run multi-process tests on isolated test machines with no real funds.
5. Commission an independent security review before public ingress.
6. Reassess every finding and obtain explicit release approval.

## Release gate

**Current result: NOT READY.** No public listener, public testnet, or mainnet
launch is approved by this review. No claim of external audit or certification
is made.
