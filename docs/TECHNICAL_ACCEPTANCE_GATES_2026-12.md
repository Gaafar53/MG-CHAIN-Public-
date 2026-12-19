# MG-CHAIN Technical Acceptance Gates — December 2026

**Assessment basis:** repository state at `dafa6a83d333aaa732b3639082dfd92d36251ca8`  
**Assessment type:** internal engineering readiness record  
**Overall release decision:** **NOT ACCEPTED for public deployment, public testnet, mainnet, or real-value use.**  
**Scope note:** this document records evidence and remaining gates. It is not a certificate, independent audit, legal approval, or production authorization.

## 1. What is implemented and evidenced

The repository contains the following V2 external-checkpoint building blocks:

- Canonical checkpoint record validation and hashing, including chain/genesis identity checks.
- A provider protocol with compare-and-append semantics and fail-closed conflict handling.
- Signed-envelope verification using pinned P-256 provider public keys.
- An authenticated adapter that verifies provider reads and append receipts.
- A recovery gate that verifies local history against a supplied authenticated checkpoint.
- Append-outcome reconciliation for ambiguous writes, with `ALREADY_APPENDED`, `NOT_APPENDED`, and `CONFLICT` outcomes.
- A regression test in which the fake backend persists an append but simulates loss of the response; the adapter later identifies the exact candidate as already appended without issuing a second write.

These tests use in-memory test doubles and ephemeral test keys. They demonstrate code-path behavior, not production durability or independent rollback resistance.

## 2. What is not implemented

The following items remain absent and block production acceptance:

1. A selected, deployed, independently administered checkpoint provider.
2. A durable authenticated append-only history API and retention policy, including proof of historical inclusion after later appends.
3. A demonstrated linearizable compare-and-append implementation under real concurrent clients.
4. Independent anti-rollback controls that survive restoration of the chain database and provider state from the same backup or device snapshot.
5. Production credential provisioning, rotation, revocation, access policy, monitoring, incident response, and disaster recovery.
6. Node startup/recovery integration with the concrete provider and explicit operational behavior when it is unavailable.
7. A complete production consensus commit/finality protocol and independently reviewed safety/liveness analysis.
8. Evidence that validators are independently operated across administrative and infrastructure domains.
9. Full production peer certificate lifecycle, abuse controls, resource limits, and operational monitoring.
10. An independent security audit with findings, remediation evidence, and a signed final report.

## 3. Acceptance tests required for a concrete provider

Before the checkpoint component can be accepted for operational use, test and retain evidence for:

- Bootstrap from an empty provider, including wrong chain/genesis rejection.
- Atomic sequential append and rejection of skipped heights or sequence numbers.
- Two or more concurrent writers: exactly one valid compare-and-append succeeds.
- Response lost after durable append: reconciliation identifies the exact candidate without retry.
- Response lost before append: reconciliation reports the unchanged prior state.
- Provider advanced by another writer: return conflict; never auto-rebase or downgrade.
- Historical audit proves whether a candidate was appended and later superseded.
- Tampered, replayed, stale, unknown-signer, and malformed signed envelopes fail closed.
- Provider outage, timeout, rate limiting, quota exhaustion, disk/storage failure, and recovery.
- Rollback attempts against provider backups, snapshots, replicas, and administrative restore paths.
- Key rotation and revocation without accepting an untrusted replacement key.
- Restart recovery after every persistence boundary, with no false externally-anchored status.

Tests must run against a provider implementation in an isolated non-production environment. Test doubles alone do not satisfy these gates.

## 4. Whole-chain release gates

The existing preliminary security review records the project as **NOT READY** for public testnet or mainnet. In particular, the repository does not yet provide a complete production consensus commit/finality path, independent validator-operation evidence, or a completed external security audit.

Therefore, passing the checkpoint tests must not be represented as MG-CHAIN approval, mainnet readiness, decentralization, or finality.

## 5. Acceptance decision

| Area | Current assessment |
|---|---|
| V2 checkpoint data validation | Implemented; automated tests present |
| Signed checkpoint authentication | Implemented; pinned-key test coverage present |
| Provider protocol and adapter | Interface and adapter implemented; production backend absent |
| Ambiguous append reconciliation | Implemented; test-double regression present |
| Historical append-only proof | Not implemented |
| Independent rollback resistance | Not demonstrated |
| Node operational integration | Not implemented |
| Production consensus/finality | Not implemented |
| Independent security audit | Not completed |
| Public deployment | **NO-GO** |

**Decision:** accept the current work only as a tested local-development foundation. Do not issue production approval or deploy a public network. Reassess only after the missing gates above have verifiable evidence and an independent reviewer has signed off.

## 6. Evidence discipline

For each future gate, retain the exact commit SHA, test command or CI run, environment, provider configuration class (never secrets), raw result, reviewer, and date. Never commit private keys, credentials, recovery phrases, or provider secrets. Do not claim that a CI pass proves external durability, rollback resistance, consensus finality, or independent audit.
