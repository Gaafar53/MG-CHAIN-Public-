# MG-CHAIN Public Testnet Roadmap

**Current status: NOT PUBLIC / NOT A TESTNET.** This document is an implementation gate, not a launch announcement.

## Why the current node cannot be exposed

The current `PeerNodeRuntime` intentionally accepts only literal loopback addresses. The local runner binds to `127.0.0.1`, and reports `public_network: false` and `finalized: false`. Do not bypass this restriction by changing the bind address or opening the port: the current transport has no TLS, authenticated peer discovery, or production ingress protections.

## Gate 0 — Freeze a reproducible network specification

- Resolve the MG Coin numeric-format blocker before freezing transaction or state-root encodings: [Issue #3](https://github.com/Gaafar53/MG-CHAIN-Public-/issues/3). The current 18-decimal asset configuration conflicts with the prototype's `2^53 - 1` integer ceiling.
- Publish and review a canonical genesis document with chain ID, protocol version, initial state, validator-set policy, and a cryptographic genesis hash.
- Define canonical serialization and hash algorithms, block validity rules, timestamp policy, transaction ordering, and state transition semantics.
- Pin dependency versions and publish reproducible build/test instructions.
- Add a public testnet disclaimer: test assets have no promised value or redemption.

**Exit evidence:** independent implementations calculate the same genesis hash and deterministic state root from the published file, including shared numeric-encoding test vectors.

## Gate 1 — Secure public transport

- Design a versioned peer protocol over TLS 1.3 (or an equivalently reviewed secure transport).
- Authenticate peers using pinned node identities or a documented certificate authority model.
- Bind peer identity to the transport session; defend against replay, downgrade, oversized frames, connection exhaustion, and malformed messages.
- Add explicit inbound/outbound peer allowlists, rate limits, connection quotas, timeouts, and safe shutdown.
- Keep private validator signing keys separate from network identity keys; document secure key storage and rotation.
- Keep the loopback runtime as a test harness. Do not expose it directly to the Internet.

**Exit evidence:** negative tests for invalid certificates, wrong identities, replay, malformed/oversized frames, resource exhaustion, and protocol-version mismatch; independent security review.

## Gate 2 — Real multi-host peer networking

- Implement peer discovery/bootstrap with operator-controlled seed nodes and signed peer records.
- Implement bounded gossip for transactions, proposals, votes, and blocks.
- Add peer scoring, duplicate suppression, backpressure, and partition/reconnect handling.
- Test across genuinely independent hosts and networks, not multiple processes on one device.

**Exit evidence:** at least four independently operated validator hosts communicate over the public Internet and recover from peer restarts and network partitions.

## Gate 3 — Canonical consensus and finality

- Complete proposal selection, round changes, locking, vote validation, and canonical commit as one audited state machine.
- Persist all safety-critical consensus state before sending acknowledgements.
- Define fork-choice/recovery behavior and deterministic replay from genesis.
- Ensure an acknowledgement is never described as finality unless a commit certificate and canonical state transition have been independently verified.

**Exit evidence:** independent nodes converge on identical committed block hashes and state roots; adversarial and crash/restart tests demonstrate safety and liveness assumptions.

## Gate 4 — Public testnet operations

- Publish operator documentation, genesis hash, seed endpoints, protocol versions, monitoring endpoints, and incident contacts.
- Provide dashboards for peer count, block height, finalized height, validator participation, latency, and errors.
- Add upgrade coordination, release signing, backups, incident response, and a security disclosure process.
- Run a sustained public testnet period with no production-value assets.

**Exit evidence:** public status page and reproducible independent operator onboarding; no unresolved critical/high security findings.

## Gate 5 — Mainnet decision

Mainnet is a separate release decision. Require external protocol/security audits, documented governance and upgrade controls, independent validator operators, recovery drills, and a public launch checklist. Do not represent testnet tokens as redeemable or transferable value.

## Numeric encoding work started

A standalone `mg_chain_numeric.py` module and unit tests now define a protocol-v2 candidate using canonical unsigned decimal strings for uint256 values and an 18-decimal MG amount parser. See [NUMERIC_ENCODING.md](NUMERIC_ENCODING.md). This helper is not yet integrated into the v1 transaction IDs, block hashes, state roots, or state engine. The existing v1 limitation remains until a versioned migration and cross-language vectors are complete.

The repository now also contains a shared V2 transaction/block/state golden vector
(`tests/v2_golden_vector.json`) verified independently by Python and JavaScript
(`tests/v2_golden_vector.mjs`). This proves deterministic cross-language hashing
for the isolated V2 prototype only; it does not activate V2 or close the migration
and mainnet gates.

## Immediate next engineering tasks

1. Keep the current loopback service private.
2. Review and run the new numeric helper tests in CI and on the Termux environment.
3. Integrate numeric v2 through an explicitly versioned transaction/state schema without changing v1 hashes.
4. Publish golden transaction-ID, block-hash, and state-root vectors and verify them in a second language.
5. Specify canonical genesis and state-root formats only after numeric encoding is fixed.
6. Write the transport threat model and TLS peer-identity design.
7. Implement secure transport behind a new runtime interface with tests; do not weaken the existing loopback guard.
8. Only then plan a multi-host test deployment.

## Current verified limitations

- Local runner is a single-device loopback harness.
- Peer runtime rejects non-loopback bind/connect addresses.
- No production TLS transport or peer discovery.
- No complete canonical block commit/finality.
- The state and block prototypes use a safe-integer ceiling incompatible with ordinary 18-decimal base-unit amounts; see [Issue #3](https://github.com/Gaafar53/MG-CHAIN-Public-/issues/3).
- No independently operated public validator set.
- Therefore MG-CHAIN is not currently a public network or mainnet.

## Verified engineering progress — 2026-12-19

The following work is now present on `main` and has passed the repository CI
workflow:

- TLS 1.3 client/server contexts with mutual certificate authentication and
  SHA-256 certificate-fingerprint allowlists.
- A loopback-only TLS peer adapter; the existing runtime still rejects
  non-loopback addresses.
- Binding the pinned TLS certificate identity to the peer identity proven by
  the signed MG peer handshake.
- Authenticated TLS PING/PONG and bounded block-batch retrieval.
- Local verification of received batch continuity, validator signature quorum,
  and deterministic candidate-state execution.
- Verified batches remain staged only; the helper does not persist, commit,
  finalize, or change the canonical chain tip.

CI evidence:
- TLS identity-binding integration: https://github.com/Gaafar53/MG-CHAIN-Public-/actions/runs/50410092787
- TLS block-batch transport and integration: https://github.com/Gaafar53/MG-CHAIN-Public-/actions/runs/50410208684
- Block-batch validation and integration: https://github.com/Gaafar53/MG-CHAIN-Public-/actions/runs/50410306358

This progress closes a local experimental transport-and-validation milestone
only. It does **not** close Public Testnet Gate 1: certificate issuance and
rotation, revocation, public ingress protections, peer discovery, independent
host testing, fuzzing, and external security review remain outstanding.
Consensus commit/finality and the numeric-encoding migration also remain
separate blockers. Do not expose this runtime or describe MG-CHAIN as a public
testnet or mainnet.
