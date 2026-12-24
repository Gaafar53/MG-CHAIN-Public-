# MG-CHAIN Multi-Host Network Test Design

**Status: DESIGN AND TEST PLAN — NOT IMPLEMENTED AS A PUBLIC NETWORK.**

This document specifies the next controlled engineering stage after the
loopback-only transport and local process tests. It does not authorize public
deployment or relax the loopback guards in the current runtime.

## Test objectives

The multi-host test is only an exit experiment for a public testnet. It must
demonstrate that separate operating-system, host, and administrative domains
can:

- authenticate peers with mutually authenticated TLS and signed application
  messages;
- exchange and verify transactions, proposals, phase votes, and bounded block
  batches;
- converge on the same deterministic candidate or committed state;
- survive restart and network partition scenarios;
- reject malformed, replayed, conflicting, stale, and unauthorized messages;
- preserve safety-critical state before acknowledging a peer.

A successful local test is not evidence for this stage.

## Minimum topology

Use at least four independent validator hosts and one isolated bootstrap host.

| Role | Minimum count | Key separation |
|---|---:|---|
| Validator node | 4 | Separate host, database, network identity, and validator signing key |
| Bootstrap/seed node | 1 | Separate network identity; no validator signing authority |
| Independent observer | 1 | Read-only; can retrieve and verify public evidence |

Each validator must be operated by a separate person or organization and use
separate infrastructure credentials. One machine with several containers or
processes does not satisfy the test.

## Trust and key configuration

The deployment must use explicit, reviewed configuration for:

- network chain ID and protocol version;
- TLS certificate trust anchors;
- certificate-to-peer-identity pins;
- revoked certificate fingerprints;
- validator public keys and epoch membership;
- bootstrap endpoints;
- connection, frame, queue, and message rate limits;
- restart and partition recovery settings.

Transport private keys must be separate from validator private keys. Private
keys and deployment secrets must not enter source control, logs, or issue
reports.

## Required transport boundary

The public-capable transport must be a separate implementation behind an
interface. It must not weaken or mutate the existing loopback-only
`PeerNodeRuntime` or `TLSPeerTransport` guards.

The implementation must enforce:

- TLS 1.3 mutual authentication;
- certificate-chain and hostname verification;
- certificate-to-peer-identity binding;
- application-level network, chain ID, and protocol-version binding;
- replay protection before application work;
- bounded canonical JSON frames;
- explicit inbound/outbound allowlists;
- handshake, idle, and read/write deadlines;
- connection and message quotas;
- graceful shutdown and non-leaking error handling.

Plaintext fallback, arbitrary self-signed certificates, silent downgrade, and
automatic trust-store updates are prohibited.

## Required test matrix

### Normal operation

1. Start all four validators and the bootstrap host.
2. Verify mutual TLS and signed application handshakes.
3. Relay a valid signed transaction and proposal.
4. Exchange PREVOTE and PRECOMMIT evidence.
5. Verify each validator independently derives the same candidate state root.
6. Verify a quorum certificate and canonical commit, once the finality state
   machine exists.
7. Restart every validator and compare reconstructed state and commit history.

### Delays and partitions

- Reorder and delay messages.
- Drop one validator, then restore it.
- Partition 2+2 validators, heal the partition, and check for convergence.
- Partition one validator for an entire round and then rejoin it.
- Pause the bootstrap host and verify existing connections remain bounded.

### Byzantine and malformed inputs

- Replay a handshake nonce.
- Change chain ID, protocol version, height, round, parent hash, or state root.
- Send conflicting PREVOTE or PRECOMMIT evidence for one validator.
- Use an unknown, expired, revoked, or mismatched TLS certificate.
- Send malformed, oversized, truncated, or slow-read frames.
- Exhaust connections and message quotas.
- Attempt database rollback or snapshot restoration.
- Replace one validator key or trust-map entry after it is active.

All adversarial cases must fail closed and leave no false committed or finalized
state.

## Persistence and recovery

Every validator must keep independent, crash-safe state for:

- canonical committed height and block hash;
- deterministic state root;
- validator-set epoch;
- phase-vote and lock evidence;
- received peer replay state;
- transport trust and revocation configuration.

After a crash or restart, independent replay must agree with the canonical
history already committed on the other hosts. Snapshot rollback, database
replacement, and conflicting peer state must be detected or rejected. A
checkpoint-provider or external anchor is not required to implement this test
design unless it is independently audited and included in the recovery model.

## Evidence retained

The test evidence must include:

- exact source commit and protocol version;
- infrastructure and network topology, with no secrets;
- peer and validator identities;
- genesis and genesis hash;
- certificate issuance and trust configuration;
- complete test commands and raw logs;
- state roots and committed block hashes;
- restart and partition timings;
- negative-test outcomes;
- named operator and independent reviewer sign-off.

Evidence must be reproducible from source. Passing a single CI run does not
close the test.

## Exit gate

The multi-host stage is complete only when at least four separate operators
demonstrate:

1. encrypted, authenticated peer connectivity;
2. identical canonical committed history;
3. deterministic state execution;
4. restart and partition recovery;
5. rejection of conflicting and malformed evidence;
6. bounded resource use under adversarial tests;
7. no unresolved critical or high security findings.

Only then may maintainers reconsider a separately approved public testnet
release. The test assets must remain non-value test assets with no redemption
or market-value claim.
